package auth

import (
	"context"
	"time"
)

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
