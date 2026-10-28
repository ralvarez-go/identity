package auth

import "context"

// AttemptLimiter counts failed credential attempts per key and enforces a
// lockout threshold. A login key is the address plus the client IP (see
// Service.Authenticate); a second-factor key is the user ID.
// Backed by Valkey/Redis via auth/cache/throttle.go.
type AttemptLimiter interface {
	// Check returns ErrLockedOut when the failure count for key has reached
	// the configured threshold. Returns nil when attempts are within limit.
	Check(ctx context.Context, key string) error

	// RecordFailure increments the failure counter for key. The counter
	// resets automatically after the configured sliding window expires.
	RecordFailure(ctx context.Context, key string) error

	// Reset clears the failure counter for key. Called on successful auth
	// so the lockout window starts fresh.
	Reset(ctx context.Context, key string) error
}
