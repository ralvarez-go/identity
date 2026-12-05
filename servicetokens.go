package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"go.ralva.dev/lib/ratelimit"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/org"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/serviceaccount"
)

const (
	// serviceSubjectPrefix prefixes the subject of a service token ("sa:<client id>"), so a
	// user token can never be taken for one. It matches jwt.ServiceSubjectPrefix.
	serviceSubjectPrefix = "sa:"
	// auditServiceTokenIssue and auditServiceTokenDenied are the audit actions of the exchange.
	auditServiceTokenIssue  = "service_token.issue"
	auditServiceTokenDenied = "service_token.denied"
	// detailReason is the key of the refusal reason in an audit event.
	detailReason = "reason"
	// auditCallerDenied is the action of a caller token that was refused.
	auditCallerDenied = "service_token.caller_denied"
)

// ApplicationReader reads an application inside the pool on the context.
// org.Service satisfies it.
type ApplicationReader interface {
	GetApplication(ctx context.Context, id string) (org.Application, error)
}

// PoolStateReader reads a pool, to refuse the service accounts of a suspended
// one. org.Service satisfies it.
type PoolStateReader interface {
	GetPool(ctx context.Context, id string) (org.Pool, error)
}

// ServiceTokenIssuer signs the token of the service-account exchange: subject
// "sa:<client id>", audience the application's code, client_id its id. The keyed JWT issuer
// satisfies it.
type ServiceTokenIssuer interface {
	IssueServiceToken(ctx context.Context, clientID, appID, appCode string) (auth.AccessToken, error)
}

// CallerVerifier verifies the token of a service caller. The JWT verifier satisfies it.
type CallerVerifier interface {
	// PeekSubject reads the subject of a token without verifying it, as a lookup key only.
	PeekSubject(raw string) (string, bool)
	// ValidateAccessForApplication verifies the signature, the expiry, the audience (the
	// application's code) and client_id (its id).
	ValidateAccessForApplication(ctx context.Context, raw, audience, appID string) (auth.Claims, error)
}

// Caller is a verified service caller: who it is and the application and pool it acts
// for, taken from the account row and the application row, never from the request.
type Caller struct {
	AccountID string
	ClientID  string
	PoolID    string
	AppID     string
	AppCode   string
	TokenID   string
}

// ServiceTokensConfig groups what the service-account exchange needs. Accounts,
// Applications, Issuer and Verifier are required, and so are the pools: Pools, or
// an Applications that is also a PoolStateReader. Audit and Limiter are optional.
type ServiceTokensConfig struct {
	Accounts     *serviceaccount.Service
	Applications ApplicationReader
	// Pools says whether an account's pool is suspended. Nil uses Applications
	// when it is a PoolStateReader.
	Pools    PoolStateReader
	Issuer   ServiceTokenIssuer
	Verifier CallerVerifier
	// Audit receives one event per exchange and per refused caller. It is best-effort.
	Audit auth.AuditRecorder
	// Limiter rate-limits the exchange by client id (FlowServiceToken). A limiter failure
	// lets the request through. Key it by IP in the transport as well.
	Limiter ratelimit.Limiter
}

// ServiceTokenResult is the outcome of a successful exchange.
type ServiceTokenResult struct {
	Token       auth.AccessToken
	Account     serviceaccount.Account
	Application org.Application
}

// ServiceTokens is the service-account half of the library: the client-credentials
// exchange and the verification of the token it mints. The pool comes from the client id
// prefix (a routing hint only: the secret is checked inside that pool), and everything
// else comes from the rows.
type ServiceTokens struct {
	cfg ServiceTokensConfig
}

// NewServiceTokens validates cfg and returns the exchange.
func NewServiceTokens(cfg ServiceTokensConfig) (*ServiceTokens, error) {
	switch {
	case cfg.Accounts == nil:
		return nil, fmt.Errorf("%w: ServiceTokensConfig.Accounts", ErrMissingDependency)
	case cfg.Applications == nil:
		return nil, fmt.Errorf("%w: ServiceTokensConfig.Applications", ErrMissingDependency)
	case cfg.Issuer == nil:
		return nil, fmt.Errorf("%w: ServiceTokensConfig.Issuer", ErrMissingDependency)
	case cfg.Verifier == nil:
		return nil, fmt.Errorf("%w: ServiceTokensConfig.Verifier", ErrMissingDependency)
	}
	if cfg.Pools == nil {
		pools, ok := cfg.Applications.(PoolStateReader)
		if !ok {
			return nil, fmt.Errorf("%w: ServiceTokensConfig.Pools", ErrMissingDependency)
		}
		cfg.Pools = pools
	}
	if cfg.Limiter != nil {
		cfg.Limiter = ratelimit.FailOpen(cfg.Limiter, func(ctx context.Context, _ string, err error) {
			slog.Default().WarnContext(ctx, "identity: service-token limiter failed, letting the request through",
				slog.Any("error", err))
		})
	}

	return &ServiceTokens{cfg: cfg}, nil
}

// poolFor returns the pool a client id routes to: its prefix, or the default pool for a
// legacy id. A malformed id routes nowhere.
func poolFor(clientID string) (string, bool) {
	if pool, ok := serviceaccount.ParseClientID(clientID); ok {
		return pool, true
	}
	if serviceaccount.IsLegacyClientID(clientID) {
		return scope.DefaultPoolID, true
	}

	return "", false
}

// ServiceToken exchanges a client id and secret for a short access token. It resolves the
// pool from the client id, authenticates inside it, checks the account's application is
// live, and mints a token whose subject is "sa:<client id>", audience the application's
// code and client_id its id. Every refusal is serviceaccount.ErrInvalidCredentials, so an
// unknown pool, an unknown account, a wrong secret and a removed application look alike.
func (s *ServiceTokens) ServiceToken(ctx context.Context, clientID, secret string) (ServiceTokenResult, error) {
	pool, routable := poolFor(clientID)
	if !routable {
		// Spend the comparison a real attempt would, so a malformed id costs about the same.
		_, _ = s.cfg.Accounts.Authenticate(scope.WithPool(ctx, scope.DefaultPoolID), "", secret)
		s.record(ctx, auditServiceTokenDenied, auth.AuditFailure, "", map[string]any{detailReason: "unroutable"})

		return ServiceTokenResult{}, serviceaccount.ErrInvalidCredentials
	}
	ctx = scope.WithPool(ctx, pool)

	if err := s.allow(ctx, clientID); err != nil {
		return ServiceTokenResult{}, err
	}
	authn, err := s.cfg.Accounts.AuthenticateDetailed(ctx, clientID, secret)
	if err != nil {
		s.record(ctx, auditServiceTokenDenied, auth.AuditFailure, "", map[string]any{detailReason: "credentials"})

		return ServiceTokenResult{}, err //nolint:wrapcheck // the sentinel is the contract
	}
	if err = s.checkPool(ctx, pool); err != nil {
		s.record(ctx, auditServiceTokenDenied, auth.AuditDenied, authn.Account.ID,
			map[string]any{detailReason: "pool"})
		if errors.Is(err, org.ErrPoolSuspended) || errors.Is(err, org.ErrPoolNotFound) {
			return ServiceTokenResult{}, serviceaccount.ErrInvalidCredentials
		}

		return ServiceTokenResult{}, fmt.Errorf("identity: service token: %w", err)
	}
	app, err := s.cfg.Applications.GetApplication(ctx, authn.Account.AppID)
	if err != nil {
		s.record(
			ctx,
			auditServiceTokenDenied,
			auth.AuditDenied,
			authn.Account.ID,
			map[string]any{detailReason: "application"},
		)
		if errors.Is(err, org.ErrApplicationNotFound) {
			return ServiceTokenResult{}, serviceaccount.ErrInvalidCredentials
		}

		return ServiceTokenResult{}, fmt.Errorf("identity: service token: read application: %w", err)
	}
	token, err := s.cfg.Issuer.IssueServiceToken(ctx, authn.Account.ClientID, app.ID, app.Code)
	if err != nil {
		return ServiceTokenResult{}, fmt.Errorf("identity: service token: issue: %w", err)
	}
	s.record(ctx, auditServiceTokenIssue, auth.AuditSuccess, authn.Account.ID, map[string]any{
		"client_id":            authn.Account.ClientID,
		"presented_client_id":  clientID,
		"used_previous_secret": authn.UsedPreviousSecret,
		"used_legacy_id":       authn.UsedLegacyClientID,
	})

	return ServiceTokenResult{Token: token, Account: authn.Account, Application: app}, nil
}

// AuthenticateCaller verifies the token of a service caller and returns the caller and a
// context scoped to its pool and application. It refuses a user token, a token whose
// account is gone or revoked, whose pool is suspended, whose application was removed, or whose audience or client_id
// is not the account's current application. Every refusal is auth.ErrTokenInvalid.
func (s *ServiceTokens) AuthenticateCaller(ctx context.Context, raw string) (Caller, context.Context, error) {
	clientID, pool, ok := s.subject(raw)
	if !ok {
		return Caller{}, ctx, auth.ErrTokenInvalid
	}
	ctx = scope.WithPool(ctx, pool)

	if err := s.checkPool(ctx, pool); err != nil {
		return s.refuse(ctx, "pool", err)
	}
	account, err := s.cfg.Accounts.Lookup(ctx, clientID)
	if err != nil {
		return s.refuse(ctx, "account", err)
	}
	app, err := s.cfg.Applications.GetApplication(ctx, account.AppID)
	if err != nil {
		return s.refuse(ctx, "application", err)
	}
	claims, err := s.cfg.Verifier.ValidateAccessForApplication(ctx, raw, app.Code, app.ID)
	if err != nil {
		return s.refuse(ctx, "token", err)
	}
	if claims.UserID != "" || claims.Subject != serviceSubjectPrefix+clientID {
		return s.refuse(ctx, "subject", auth.ErrTokenInvalid)
	}

	caller := Caller{
		AccountID: account.ID, ClientID: account.ClientID, PoolID: pool,
		AppID: app.ID, AppCode: app.Code, TokenID: claims.TokenID,
	}

	return caller, scope.WithApplication(ctx, app.ID, app.Code), nil
}

// checkPool refuses a pool that is suspended, or whose state cannot be read.
func (s *ServiceTokens) checkPool(ctx context.Context, poolID string) error {
	pool, err := s.cfg.Pools.GetPool(ctx, poolID)
	if err != nil {
		return fmt.Errorf("read pool: %w", err)
	}
	if pool.Suspended() {
		return org.ErrPoolSuspended
	}

	return nil
}

// subject reads the claimed client id and the pool it routes to from an unverified token.
func (s *ServiceTokens) subject(raw string) (clientID, pool string, ok bool) {
	sub, peeked := s.cfg.Verifier.PeekSubject(raw)
	clientID, hasPrefix := strings.CutPrefix(sub, serviceSubjectPrefix)
	if !peeked || !hasPrefix {
		return "", "", false
	}
	pool, routable := poolFor(clientID)

	return clientID, pool, routable
}

// refuse records the refusal and returns auth.ErrTokenInvalid.
func (s *ServiceTokens) refuse(ctx context.Context, reason string, _ error) (Caller, context.Context, error) {
	s.record(ctx, auditCallerDenied, auth.AuditDenied, "", map[string]any{detailReason: reason})

	return Caller{}, ctx, auth.ErrTokenInvalid
}

// allow charges clientID against the exchange limiter.
func (s *ServiceTokens) allow(ctx context.Context, clientID string) error {
	if s.cfg.Limiter == nil {
		return nil
	}
	key := "identity:flow:" + string(FlowServiceToken) + ":" + scope.Pool(ctx) + ":" + strings.ToLower(clientID)
	result, _ := s.cfg.Limiter.Allow(ctx, key) // FailOpen never returns an error
	if result.Allowed {
		return nil
	}

	return &RateLimitedError{Flow: FlowServiceToken, RetryAfter: result.RetryAfter}
}

// record appends an audit event, best-effort: a failing audit store does not fail the call.
func (s *ServiceTokens) record(
	ctx context.Context,
	action string,
	outcome auth.AuditOutcome,
	target string,
	detail map[string]any,
) {
	if s.cfg.Audit == nil {
		return
	}
	_ = s.cfg.Audit.RecordAudit(
		ctx,
		auth.AuditEvent{Action: action, Outcome: outcome, TargetID: target, Detail: detail},
	)
}
