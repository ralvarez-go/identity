package auth

import (
	"context"
	"time"
)

// ScopedPreAuthStore is the optional extension of PreAuthStore that binds the
// pending second factor to the pool and application that began it (ADR 0008).
// A store that does not implement it keeps the user-only behavior; the service
// then cannot tell a ceremony moved to another application.
type ScopedPreAuthStore interface {
	// SetScoped stores token -> (userID, poolID, appID) with the given TTL.
	SetScoped(ctx context.Context, token, userID, poolID, appID string, ttl time.Duration) error
	// GetScoped returns the user, pool and application for token.
	GetScoped(ctx context.Context, token string) (
		userID, poolID, appID string, ok bool, err error,
	)
}

// PreAuthStore holds short-lived tokens that bridge credential verification
// to second-factor completion. Backed by a fast cache (Valkey/Redis), not
// Postgres — these tokens are short-lived and read-once.
//
// The raw token is the store key; there is no secondary hash. The security
// model relies on the short TTL and the one-shot consumption via Delete.
type PreAuthStore interface {
	// Set stores a mapping from token → userID with the given TTL.
	Set(ctx context.Context, token string, userID string, ttl time.Duration) error

	// Get retrieves the userID associated with token.
	// Returns ok=false (and no error) when the token is absent or expired.
	Get(ctx context.Context, token string) (userID string, ok bool, err error)

	// Delete removes the token, consuming it. Must be called after a
	// successful CompleteTwoFA to prevent replay within the TTL window.
	Delete(ctx context.Context, token string) error
}
