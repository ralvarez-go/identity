package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/user"
)

// MaxImpersonationReasonLen bounds the reason given to Impersonate, in bytes.
const MaxImpersonationReasonLen = 500

// Impersonation is an access token that acts as another user. It has no refresh
// token: it ends when Access expires — the access token lifetime, or
// Config.ImpersonationTTL when set — or sooner with EndImpersonation.
type Impersonation struct {
	ExpiresAt time.Time
	// Access is the signed token. Hand it to the administrator's client like any
	// access token.
	Access  string
	TokenID string
}

// ImpersonationTarget is what WithImpersonationPolicy sees: the target account
// already loaded and validated (it exists, is active and is not an
// administrator), so a policy adds no query of its own.
type ImpersonationTarget struct {
	ActorID  string
	TargetID string
	Reason   string
	// Target is the account the administrator wants to act as.
	Target user.User
}

// ImpersonationPolicy is the last check before an impersonation token is
// minted, after the built-in rules and before the Before hooks. Return an error
// wrapping auth.ErrImpersonationDenied to refuse the target (the caller maps it
// to 403); any other error is an infrastructure failure and maps to 500.
type ImpersonationPolicy func(ctx context.Context, target ImpersonationTarget) error

// WithImpersonationPolicy registers the target policy: an opt-out, a customer
// tier, a support contract. It runs after the built-in checks (not oneself, an
// active target, not an administrator) and before WithBeforeImpersonate, with
// the account already loaded. A nil policy is ignored.
func WithImpersonationPolicy(fn ImpersonationPolicy) Option {
	return func(cfg *Config) {
		if fn != nil {
			cfg.impersonationPolicy = fn
		}
	}
}

// WithImpersonationTTL shortens the lifetime of an impersonation token below
// the access token's (Config.ImpersonationTTL). Zero, the default, keeps the
// issuer's access lifetime. A value above it is capped to the access lifetime
// by the issuer, so an impersonation never outlives a normal session. Needs an
// issuer that implements auth.AccessTokenTTLIssuer — both auth/jwt issuers do;
// New reports auth.ErrUnsupported otherwise.
func WithImpersonationTTL(ttl time.Duration) Option {
	return func(cfg *Config) {
		cfg.Auth.ImpersonationTTL = ttl
	}
}

// Impersonate lets an administrator act as another user, for support. actor is
// the administrator's own verified claims; who may call it at all is the
// caller's decision (gate the route with a permission), because identity does
// not know which of your roles may.
//
// The token it returns names the user as its subject and the administrator in its
// Actor claim (the "act" claim of RFC 8693), is never refreshable, and is refused
// by everything that needs a fresh session (auth.RequireFresh returns
// auth.ErrImpersonated). The actor's own session must be fresh
// (auth.ErrStaleSession), and cannot itself be an impersonation
// (auth.ErrImpersonated). The built-in checks return auth.ErrImpersonationDenied
// for impersonating oneself or another administrator (the Config.AdminRole
// holders), and auth.ErrUserInactive for a target that cannot sign in. reason is
// free text for the audit record, at most MaxImpersonationReasonLen bytes; it is
// passed to the hooks, not stored here.
//
// Record the event with WithAfterImpersonate. Actions that identity can only
// guard by user id (ChangePassword, TOTP setup, passkey registration) cannot see
// the Actor claim: refuse an impersonation at the HTTP layer
// (identitygin.RejectImpersonation).
func (a *Service) Impersonate(
	ctx context.Context,
	actor auth.Claims,
	targetUserID, reason string,
) (Impersonation, error) {
	issuer, ok := a.authn.(auth.ImpersonationAuthenticator)
	if !ok {
		return Impersonation{}, auth.ErrUnsupported
	}
	if err := auth.RequireFresh(actor, a.cfg.FreshSessionAge); err != nil {
		return Impersonation{}, fmt.Errorf("app: impersonate: %w", err)
	}
	if err := a.checkImpersonationTarget(ctx, actor.UserID, targetUserID, reason); err != nil {
		return Impersonation{}, fmt.Errorf("app: impersonate: %w", err)
	}
	if err := runBefore(ctx, "app: impersonate", a.cfg.hooks.beforeImpersonate,
		ImpersonateInput{ActorID: actor.UserID, TargetID: targetUserID, Reason: reason}); err != nil {
		return Impersonation{}, err
	}

	var token auth.AccessToken
	err := a.withinTx(ctx, func(ctx context.Context) error {
		issued, issueErr := issuer.IssueImpersonation(ctx, actor.UserID, targetUserID)
		if issueErr != nil {
			return fmt.Errorf("issue token: %w", issueErr)
		}
		token = issued

		return a.appendEvent(ctx, EventImpersonationStarted, targetUserID, eventPayload{
			UserID: targetUserID, ActorID: actor.UserID, TargetID: targetUserID, SessionID: issued.ID,
		})
	})
	if err != nil {
		return Impersonation{}, fmt.Errorf("app: impersonate: %w", err)
	}
	runAfter(ctx, a.logger(), "impersonate", a.cfg.hooks.afterImpersonate, ImpersonateEvent{
		ActorID: actor.UserID, TargetID: targetUserID, TokenID: token.ID, Reason: reason, ExpiresAt: token.ExpiresAt,
	})
	a.observe(ctx, func(o Observer) {
		o.Impersonate(ctx, ImpersonationObservation{Action: ImpersonationStarted})
	})

	return Impersonation{Access: token.Raw, TokenID: token.ID, ExpiresAt: token.ExpiresAt}, nil
}

// checkImpersonationTarget applies the built-in rules that do not depend on the
// token machinery.
func (a *Service) checkImpersonationTarget(ctx context.Context, actorID, targetID, reason string) error {
	switch {
	case actorID == "" || targetID == "":
		return fmt.Errorf("%w: missing user", auth.ErrImpersonationDenied)
	case actorID == targetID:
		return fmt.Errorf("%w: cannot impersonate oneself", auth.ErrImpersonationDenied)
	case len(reason) > MaxImpersonationReasonLen:
		return fmt.Errorf("%w: reason is over %d bytes", auth.ErrImpersonationDenied, MaxImpersonationReasonLen)
	}
	target, err := a.users.GetByID(ctx, targetID)
	if err != nil {
		return fmt.Errorf("get target: %w", err)
	}
	if target.Status != user.StatusActive {
		return auth.ErrUserInactive
	}
	admin, err := a.holdsAdminRole(ctx, targetID)
	if err != nil {
		return err
	}
	if admin {
		return fmt.Errorf("%w: the target is an administrator", auth.ErrImpersonationDenied)
	}
	if a.cfg.impersonationPolicy != nil {
		in := ImpersonationTarget{Target: target, ActorID: actorID, TargetID: targetID, Reason: reason}
		if err := a.cfg.impersonationPolicy(ctx, in); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}

	return nil
}

// holdsAdminRole reports whether the user holds Config.AdminRole. A deployment
// without that role has no administrators to protect.
func (a *Service) holdsAdminRole(ctx context.Context, userID string) (bool, error) {
	role, err := a.roles.GetRoleByCode(ctx, string(a.cfg.AdminRole))
	if err != nil {
		if errors.Is(err, auth.ErrRoleNotFound) {
			return false, nil
		}

		return false, fmt.Errorf("get admin role: %w", err)
	}

	return a.userHoldsRole(ctx, userID, role.ID)
}

// EndImpersonation revokes the impersonation token in claims, so the
// administrator can leave the session before it expires. It returns
// auth.ErrNotImpersonating for claims that are an ordinary session, so it can
// never be used to sign oneself out by accident.
func (a *Service) EndImpersonation(ctx context.Context, claims auth.Claims) error {
	if claims.Actor == "" {
		return auth.ErrNotImpersonating
	}
	err := a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.authn.Logout(ctx, claims.TokenID, ""); err != nil {
			return fmt.Errorf("logout: %w", err)
		}

		return a.appendEvent(ctx, EventImpersonationEnded, claims.UserID, eventPayload{
			UserID: claims.UserID, ActorID: claims.Actor, TargetID: claims.UserID, SessionID: claims.TokenID,
		})
	})
	if err != nil {
		return fmt.Errorf("app: end impersonation: %w", err)
	}
	runAfter(ctx, a.logger(), "end impersonation", a.cfg.hooks.afterEndImperson, EndImpersonationEvent{
		ActorID: claims.Actor, TargetID: claims.UserID, TokenID: claims.TokenID,
	})
	a.observe(ctx, func(o Observer) {
		o.Impersonate(ctx, ImpersonationObservation{Action: ImpersonationEnded})
	})

	return nil
}
