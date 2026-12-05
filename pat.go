package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/tokenhash"
	"go.ralva.dev/identity/v3/user"
)

// ErrPATsNotConfigured is returned by the PAT use cases when Config.PATs was
// not supplied to New.
var ErrPATsNotConfigured = errors.New("app: personal access tokens not configured")

// ErrPATTTLExceeded is returned by CreatePAT when Config.PATMaxTTL is set and
// the requested expiry is missing or further out than the cap. It wraps
// pat.ErrInvalidExpiry, so callers that map that error keep working.
var ErrPATTTLExceeded = fmt.Errorf("%w: exceeds the maximum token lifetime", pat.ErrInvalidExpiry)

// CreatePATSpec is everything a new token carries besides its owner.
type CreatePATSpec struct {
	// ExpiresAt is optional; nil never expires.
	ExpiresAt *time.Time
	// Name is the human-readable label; required.
	Name string
	// Scope is the token's reach; empty is pat.ScopeApplication.
	Scope pat.Scope
	// Permissions narrows the token; empty keeps the owner's full set.
	Permissions []string
	// RateLimit is the token's per-minute budget; zero means none.
	RateLimit int
}

// CreatedPAT is the result of CreatePAT. Raw is the only place the plaintext
// token ever exists: show it to the owner once and discard it.
type CreatedPAT struct {
	Raw   string
	Token pat.PersonalAccessToken
}

// CreatePAT issues a new personal access token for userID. expiresAt is
// optional (nil means the token never expires) and must be in the future.
// Returns pat.ErrInvalidName for a blank name and pat.ErrInvalidExpiry for a
// non-future expiry. When Config.PATMaxTTL is positive a nil expiry, or one
// beyond now+PATMaxTTL, yields ErrPATTTLExceeded.
func (a *Service) CreatePAT(ctx context.Context, userID, name string, expiresAt *time.Time) (CreatedPAT, error) {
	return a.CreatePATWithScope(ctx, userID, name, expiresAt, pat.ScopeApplication)
}

// CreatePATWithScope is CreatePAT with the PAT's reach. A pool-scoped token is
// refused with pat.ErrScopeDenied unless the pool's pat_scope_max allows it and
// the application is not isolated.
func (a *Service) CreatePATWithScope(
	ctx context.Context,
	userID, name string,
	expiresAt *time.Time,
	patScope pat.Scope,
) (CreatedPAT, error) {
	return a.CreatePATWithPermissions(ctx, userID, name, expiresAt, patScope, nil)
}

// CreatePATWithPermissions is CreatePATWithScope with permission scopes: the
// token may exercise only these codes, and only while its owner still holds
// them. A code the owner does not hold is pat.ErrPermissionDenied — a scope
// narrows, it never grants. Empty permissions keep the owner's full set.
func (a *Service) CreatePATWithPermissions(
	ctx context.Context,
	userID, name string,
	expiresAt *time.Time,
	patScope pat.Scope,
	permissions []string,
) (CreatedPAT, error) {
	return a.CreatePATSpec(ctx, userID, CreatePATSpec{
		Name: name, ExpiresAt: expiresAt, Scope: patScope, Permissions: permissions,
	})
}

// CreatePATSpec is CreatePAT with everything a token carries: reach, permission
// scopes and its own rate budget.
func (a *Service) CreatePATSpec(ctx context.Context, userID string, spec CreatePATSpec) (CreatedPAT, error) {
	name, expiresAt, patScope, permissions := spec.Name, spec.ExpiresAt, spec.Scope, spec.Permissions
	if a.cfg.PATs == nil {
		return CreatedPAT{}, ErrPATsNotConfigured
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return CreatedPAT{}, pat.ErrInvalidName
	}
	if expiresAt != nil && !expiresAt.After(time.Now()) {
		return CreatedPAT{}, pat.ErrInvalidExpiry
	}
	if ttlCap := a.cfg.PATMaxTTL; ttlCap > 0 && (expiresAt == nil || expiresAt.After(time.Now().Add(ttlCap))) {
		return CreatedPAT{}, ErrPATTTLExceeded
	}

	if err := pat.ValidateRateLimit(spec.RateLimit); err != nil {
		return CreatedPAT{}, fmt.Errorf("app: create pat: %w", err)
	}
	normalized, err := pat.NormalizePermissions(permissions)
	if err != nil {
		return CreatedPAT{}, fmt.Errorf("app: create pat: %w", err)
	}
	if len(normalized) > 0 {
		held, heldErr := a.GetUserPermissions(ctx, userID)
		if heldErr != nil {
			return CreatedPAT{}, fmt.Errorf("app: create pat: %w", heldErr)
		}
		for _, code := range normalized {
			if !slices.Contains(held, code) {
				return CreatedPAT{}, fmt.Errorf("app: create pat: %q: %w", code, pat.ErrPermissionDenied)
			}
		}
	}

	if patScope == "" {
		patScope = pat.ScopeApplication
	}
	if patScope == pat.ScopePool && a.patScope != nil {
		allowed, scopeErr := a.patScope.PATScopeAllowed(
			ctx, scope.Pool(ctx), scope.ApplicationID(ctx), string(patScope),
		)
		if scopeErr != nil {
			return CreatedPAT{}, fmt.Errorf("app: create pat: %w", scopeErr)
		}
		if !allowed {
			return CreatedPAT{}, pat.ErrScopeDenied
		}
	}

	id := uuid.NewV7()
	raw, hash, err := pat.GenerateToken(a.cfg.PATPrefix)
	if err != nil {
		return CreatedPAT{}, fmt.Errorf("app: create pat: %w", err)
	}

	rec, err := a.cfg.PATs.Insert(ctx, pat.InsertParams{
		ID:          id.String(),
		UserID:      userID,
		AppID:       scope.ApplicationID(ctx),
		Name:        name,
		TokenHash:   hash,
		TokenPrefix: pat.DisplayPrefix(raw),
		ExpiresAt:   expiresAt,
		Scope:       patScope,
		Permissions: normalized,
		RateLimit:   spec.RateLimit,
	})
	if err != nil {
		return CreatedPAT{}, fmt.Errorf("app: create pat: %w", err)
	}
	return CreatedPAT{Raw: raw, Token: rec}, nil
}

// patTouchDue reports whether rec's last_used_at is stale enough to refresh.
func (a *Service) patTouchDue(rec pat.PersonalAccessToken, now time.Time) bool {
	if rec.LastUsedAt == nil || a.cfg.PATTouchInterval < 0 {
		return true
	}
	return now.Sub(*rec.LastUsedAt) >= a.cfg.PATTouchInterval
}

// revokeAllCredentials ends every credential a user holds: their sessions
// (access and refresh tokens) and, when PATs are configured, their personal
// access tokens. Every "log this user out everywhere" path goes through it, so
// a password change, reset, suspension or deletion cannot leave a long-lived
// PAT behind.
func (a *Service) revokeAllCredentials(ctx context.Context, userID string) error {
	if err := a.authn.LogoutAll(ctx, userID); err != nil {
		return err //nolint:wrapcheck // callers wrap with their own operation context
	}
	a.revokeTrustedDevices(ctx, userID)
	if a.cfg.PATs == nil {
		return nil
	}
	if err := a.cfg.PATs.RevokeAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("revoke personal access tokens: %w", err)
	}
	return nil
}

// revokeOtherCredentials is revokeAllCredentials except the session behind
// currentRefreshToken survives (see auth.OtherSessionTerminator).
// Personal access tokens are still all revoked: they have no session to keep.
func (a *Service) revokeOtherCredentials(ctx context.Context, userID, currentRefreshToken string) error {
	if terminator, ok := a.authn.(auth.OtherSessionTerminator); ok {
		if err := terminator.LogoutOthers(ctx, userID, currentRefreshToken); err != nil {
			return err //nolint:wrapcheck // callers wrap with their own operation context
		}
	} else if err := a.authn.LogoutAll(ctx, userID); err != nil {
		return err //nolint:wrapcheck // callers wrap with their own operation context
	}
	if a.cfg.PATs == nil {
		return nil
	}
	if err := a.cfg.PATs.RevokeAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("revoke personal access tokens: %w", err)
	}
	return nil
}

// ListPATs returns userID's non-revoked personal access tokens, newest first.
// Records carry only the hash and display prefix, never the raw token.
func (a *Service) ListPATs(ctx context.Context, userID string) ([]pat.PersonalAccessToken, error) {
	if a.cfg.PATs == nil {
		return nil, ErrPATsNotConfigured
	}
	tokens, err := a.cfg.PATs.ListByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("app: list pats: %w", err)
	}
	return tokens, nil
}

// RevokePAT revokes the PAT with the given id, scoped to userID so a caller can
// only revoke their own tokens. Returns pat.ErrNotFound when the id is
// malformed, unknown, owned by someone else, or already revoked.
func (a *Service) RevokePAT(ctx context.Context, id, userID string) error {
	if a.cfg.PATs == nil {
		return ErrPATsNotConfigured
	}
	// A malformed id can never match a row; report it as not-found rather than
	// surfacing a database cast error.
	if _, err := uuid.Parse(id); err != nil {
		return pat.ErrNotFound
	}
	if err := a.cfg.PATs.Revoke(ctx, id, userID); err != nil {
		return fmt.Errorf("app: revoke pat: %w", err)
	}
	return nil
}

// AuthenticatePAT resolves a raw personal access token to the same auth.Claims
// a cookie session yields, so downstream authorization runs unchanged. Treat
// pat.ErrNotFound, pat.ErrRevoked, pat.ErrExpired, auth.ErrUserInactive and
// auth.ErrNotMember as "reject the request" (401); any other error is an
// infrastructure failure.
//
// With a membership gate wired (Deps.Entry) and an application on the context,
// the owner must pass it, as at every sign-in and refresh: a pool-scoped token
// does not admit a user to an application they may not enter. The gate fails
// closed, so a failure it cannot classify is auth.ErrNotMember too.
//
// Unlike ValidateAccessToken, which never consults the user's status and
// relies on SuspendAccount revoking sessions, PATs are not touched by
// LogoutAll — so the owner's status is checked here on every call and only an
// active account authenticates.
func (a *Service) AuthenticatePAT(ctx context.Context, raw string) (auth.Claims, error) {
	if a.cfg.PATs == nil {
		return auth.Claims{}, ErrPATsNotConfigured
	}
	if raw == "" {
		return auth.Claims{}, pat.ErrNotFound
	}

	rec, err := a.cfg.PATs.GetByHash(ctx, tokenhash.Sum(raw))
	if err != nil {
		return auth.Claims{}, fmt.Errorf("app: authenticate pat: %w", err)
	}
	// The port contract says GetByHash rejects revoked/expired tokens; re-check
	// so a repository that forgets can never authenticate one.
	if err := rec.Check(time.Now()); err != nil {
		return auth.Claims{}, fmt.Errorf("app: authenticate pat: %w", err)
	}

	owner, err := a.users.GetByID(ctx, rec.UserID)
	if err != nil {
		// GetByID reports soft-deleted accounts as not found.
		if errors.Is(err, user.ErrNotFound) {
			return auth.Claims{}, auth.ErrUserInactive
		}
		return auth.Claims{}, fmt.Errorf("app: authenticate pat: get owner: %w", err)
	}
	if owner.Status != user.StatusActive {
		return auth.Claims{}, auth.ErrUserInactive
	}
	if err := a.patEntry(ctx, rec.UserID); err != nil {
		return auth.Claims{}, fmt.Errorf("app: authenticate pat: %w", err)
	}

	if rec.RateLimit > 0 && a.cfg.PATRateLimiter != nil {
		allowed, limitErr := a.cfg.PATRateLimiter.Allow(ctx, rec.ID, rec.RateLimit)
		if limitErr != nil {
			// Fail open, as the flow limiters do: a limiter outage must not
			// reject every token.
			a.logger().WarnContext(ctx, "identity: pat rate limiter failed; letting the token through",
				slog.String("pat_id", rec.ID), slog.Any("error", limitErr))
		} else if !allowed {
			return auth.Claims{}, fmt.Errorf("app: authenticate pat: %w", pat.ErrRateLimited)
		}
	}

	// Best-effort: a failed last-used write must never fail the request. It is
	// also throttled — rec already carries LastUsedAt, so a token used within
	// PATTouchInterval costs no write.
	if a.patTouchDue(rec, time.Now()) {
		_ = a.cfg.PATs.TouchLastUsed(ctx, rec.ID)
	}

	claims := auth.Claims{Subject: rec.UserID, UserID: rec.UserID}
	if len(rec.Permissions) > 0 {
		claims.Scopes = &auth.PermissionScopes{Codes: rec.Permissions}
	}

	return claims, nil
}

// patEntry runs the membership gate for a token's owner when one is wired and the
// call acts for an application, as the sign-in and refresh paths do.
func (a *Service) patEntry(ctx context.Context, userID string) error {
	gate := a.cfg.AuthExtensions.Entry
	if gate == nil || !scope.HasApplication(ctx) {
		return nil
	}
	if err := gate.CanEnter(ctx, userID, scope.Pool(ctx), scope.ApplicationID(ctx)); err != nil {
		return fmt.Errorf("%w: %w", auth.ErrNotMember, err)
	}

	return nil
}
