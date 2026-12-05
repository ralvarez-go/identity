package identity_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.ralva.dev/lib/ratelimit"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/org"
	orgmemory "go.ralva.dev/identity/v3/org/memory"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/serviceaccount"
	samemory "go.ralva.dev/identity/v3/serviceaccount/memory"
)

const (
	stPoolA = "00000000-0000-7000-8000-0000000000a1"
	stPoolB = "00000000-0000-7000-8000-0000000000b1"
	stAppA  = "00000000-0000-7000-8000-0000000000a2"
	stAppB  = "00000000-0000-7000-8000-0000000000b2"
)

// auditSink records the audit events a test checks.
type auditSink struct {
	events []auth.AuditEvent
	mu     sync.Mutex
}

// denyAll is a limiter whose budget is spent.
type denyAll struct{}

type stRig struct {
	tokens   *identity.ServiceTokens
	accounts *serviceaccount.Service
	svcStore *samemory.Store
	orgs     *org.Service
	tstore   *orgmemory.Store
	issuer   *jwt.KeyedIssuer
	audit    *auditSink
}

func (denyAll) Allow(context.Context, string) (ratelimit.Result, error) {
	return ratelimit.Result{Allowed: false, RetryAfter: time.Minute}, nil
}

func (a *auditSink) RecordAudit(_ context.Context, e auth.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)

	return nil
}

func (a *auditSink) last() auth.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.events) == 0 {
		return auth.AuditEvent{}
	}

	return a.events[len(a.events)-1]
}

func newSTRig(t *testing.T, mutate func(*identity.ServiceTokensConfig)) *stRig {
	t.Helper()
	ctx := context.Background()
	tstore := orgmemory.NewStore(orgmemory.WithRequiredPool())
	for pool, app := range map[string]string{stPoolA: stAppA, stPoolB: stAppB} {
		_, err := tstore.CreatePool(ctx, org.Pool{ID: pool, Code: "p-" + pool[len(pool)-2:], Name: "P"})
		require.NoError(t, err)
		_, err = tstore.CreateApplication(ctx, org.Application{
			ID: app, Code: "app-" + app[len(app)-2:], Name: "A", PoolID: pool,
		})
		require.NoError(t, err)
	}
	key, err := jwt.GenerateKey()
	require.NoError(t, err)
	issuer, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{Active: key, AccessTTL: time.Minute, RefreshTTL: time.Hour})
	require.NoError(t, err)
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{Keys: jwt.NewStaticKeys(key.Public())})
	require.NoError(t, err)

	r := &stRig{
		accounts: nil, svcStore: samemory.NewStore(samemory.WithRequiredPool()),
		orgs: org.NewService(tstore), tstore: tstore, issuer: issuer, audit: &auditSink{},
	}
	r.accounts = serviceaccount.NewService(r.svcStore)
	cfg := identity.ServiceTokensConfig{
		Accounts: r.accounts, Applications: r.orgs, Issuer: issuer, Verifier: verifier, Audit: r.audit,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	r.tokens, err = identity.NewServiceTokens(cfg)
	require.NoError(t, err)

	return r
}

func (r *stRig) create(t *testing.T, pool, app string) (account serviceaccount.Account, secret string) {
	t.Helper()
	acc, secret, err := r.accounts.Create(scope.WithPool(context.Background(), pool), app, "svc")
	require.NoError(t, err)

	return acc, secret
}

func TestNewServiceTokens_requiresItsPorts(t *testing.T) {
	t.Parallel()
	_, err := identity.NewServiceTokens(identity.ServiceTokensConfig{})
	require.ErrorIs(t, err, identity.ErrMissingDependency)
}

func TestServiceToken_issuesATokenBoundToTheAccountsApplication(t *testing.T) {
	t.Parallel()
	r := newSTRig(t, nil)
	acc, secret := r.create(t, stPoolA, stAppA)

	res, err := r.tokens.ServiceToken(context.Background(), acc.ClientID, secret)
	require.NoError(t, err)
	require.Equal(t, stAppA, res.Application.ID)
	require.Equal(t, acc.ID, res.Account.ID)

	caller, ctx, err := r.tokens.AuthenticateCaller(context.Background(), res.Token.Raw)
	require.NoError(t, err)
	require.Equal(t, identity.Caller{
		AccountID: acc.ID, ClientID: acc.ClientID, PoolID: stPoolA, AppID: stAppA,
		AppCode: res.Application.Code, TokenID: caller.TokenID,
	}, caller)
	require.Equal(t, stPoolA, scope.Pool(ctx))
	id, code, err := scope.RequireApplication(ctx)
	require.NoError(t, err)
	require.Equal(t, stAppA, id)
	require.Equal(t, res.Application.Code, code)

	require.Equal(t, "service_token.issue", r.audit.last().Action)
	require.Equal(t, auth.AuditSuccess, r.audit.last().Outcome)
}

func TestServiceToken_everyRefusalLooksTheSame(t *testing.T) {
	t.Parallel()
	r := newSTRig(t, nil)
	acc, secret := r.create(t, stPoolA, stAppA)
	otherPool := stPoolB + serviceClientSuffix(acc.ClientID)

	for name, tc := range map[string]struct{ clientID, secret string }{
		"wrong secret":               {acc.ClientID, "nope"},
		"unknown account":            {stPoolA + ".00ff00ff00ff00ff00ff00ff", secret},
		"another pool's prefix":      {otherPool, secret},
		"a pool that does not exist": {"00000000-0000-7000-8000-00000000ffff.00ff00ff", secret},
		"a malformed prefix":         {"not-a-uuid.00ff", secret},
		"empty":                      {"", secret},
	} {
		_, err := r.tokens.ServiceToken(context.Background(), tc.clientID, tc.secret)
		require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials, name)
	}
	require.Equal(t, auth.AuditFailure, r.audit.last().Outcome)
}

func serviceClientSuffix(clientID string) string {
	_, rest, _ := strings.Cut(clientID, ".")

	return "." + rest
}

func TestServiceToken_refusesAnAccountWhoseApplicationIsGone(t *testing.T) {
	t.Parallel()
	r := newSTRig(t, nil)
	acc, secret := r.create(t, stPoolA, stAppA)
	require.NoError(t, r.tstore.DeleteApplication(scope.WithPool(context.Background(), stPoolA), stAppA, ""))

	_, err := r.tokens.ServiceToken(context.Background(), acc.ClientID, secret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
}

func TestServiceToken_isRateLimitedByClientID(t *testing.T) {
	t.Parallel()
	r := newSTRig(t, func(c *identity.ServiceTokensConfig) { c.Limiter = denyAll{} })
	acc, secret := r.create(t, stPoolA, stAppA)

	_, err := r.tokens.ServiceToken(context.Background(), acc.ClientID, secret)
	require.ErrorIs(t, err, identity.ErrRateLimited)
}

func TestAuthenticateCaller_refusals(t *testing.T) {
	t.Parallel()
	r := newSTRig(t, nil)
	acc, secret := r.create(t, stPoolA, stAppA)
	other, otherSecret := r.create(t, stPoolB, stAppB)
	ctx := context.Background()

	good, err := r.tokens.ServiceToken(ctx, acc.ClientID, secret)
	require.NoError(t, err)
	_, _, err = r.tokens.AuthenticateCaller(ctx, "garbage")
	require.ErrorIs(t, err, auth.ErrTokenInvalid)

	t.Run("a user token", func(t *testing.T) {
		t.Parallel()
		user, err := r.issuer.IssueAccess(
			scope.WithApplication(ctx, stAppA, "app-a2"),
			"user-1",
			auth.Claims{UserID: "user-1"},
		)
		require.NoError(t, err)
		_, _, err = r.tokens.AuthenticateCaller(ctx, user.Raw)
		require.ErrorIs(t, err, auth.ErrTokenInvalid)
	})
	t.Run("a token minted for another application than the account's", func(t *testing.T) {
		t.Parallel()
		forged, err := r.issuer.IssueServiceToken(ctx, acc.ClientID, stAppB, "app-b2")
		require.NoError(t, err)
		_, _, err = r.tokens.AuthenticateCaller(ctx, forged.Raw)
		require.ErrorIs(t, err, auth.ErrTokenInvalid)
	})
	t.Run("a token naming an account that does not exist", func(t *testing.T) {
		t.Parallel()
		ghost, err := r.issuer.IssueServiceToken(ctx, stPoolA+".00ff00ff00ff", stAppA, "app-a2")
		require.NoError(t, err)
		_, _, err = r.tokens.AuthenticateCaller(ctx, ghost.Raw)
		require.ErrorIs(t, err, auth.ErrTokenInvalid)
	})
	t.Run("the other pool's account still works", func(t *testing.T) {
		t.Parallel()
		res, err := r.tokens.ServiceToken(ctx, other.ClientID, otherSecret)
		require.NoError(t, err)
		caller, _, err := r.tokens.AuthenticateCaller(ctx, res.Token.Raw)
		require.NoError(t, err)
		require.Equal(t, stPoolB, caller.PoolID)
	})

	// Revoking the account cuts a token that has not expired.
	require.NoError(t, r.accounts.Revoke(scope.WithPool(ctx, stPoolA), acc.ID))
	_, _, err = r.tokens.AuthenticateCaller(ctx, good.Token.Raw)
	require.ErrorIs(t, err, auth.ErrTokenInvalid, "a revoked account's token must stop at the next request")
}

func TestServiceTokens_refuseASuspendedPool(t *testing.T) {
	t.Parallel()
	r := newSTRig(t, nil)
	acc, secret := r.create(t, stPoolA, stAppA)
	ctx := context.Background()
	minted, err := r.tokens.ServiceToken(ctx, acc.ClientID, secret)
	require.NoError(t, err)

	require.NoError(t, r.orgs.SuspendPool(ctx, stPoolA, "unpaid"))

	_, err = r.tokens.ServiceToken(ctx, acc.ClientID, secret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
	_, _, err = r.tokens.AuthenticateCaller(ctx, minted.Token.Raw)
	require.ErrorIs(t, err, auth.ErrTokenInvalid)

	require.NoError(t, r.orgs.ResumePool(ctx, stPoolA))
	_, _, err = r.tokens.AuthenticateCaller(ctx, minted.Token.Raw)
	require.NoError(t, err)
}
