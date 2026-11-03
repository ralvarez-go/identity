package pat

import "errors"

var (
	// ErrScopeDenied is returned when a pool-scoped PAT is not allowed by the
	// pool ceiling or the application is isolated.
	ErrScopeDenied = errors.New("pat: pool scope denied")
	// ErrNotFound is returned when no PAT matches the lookup, or when Revoke
	// targets a PAT the caller does not own (or that is already revoked).
	ErrNotFound = errors.New("pat: not found")

	// ErrRevoked is returned when a PAT looked up by hash has been revoked.
	ErrRevoked = errors.New("pat: revoked")

	// ErrExpired is returned when a PAT looked up by hash is past its expiry.
	ErrExpired = errors.New("pat: expired")

	// ErrInvalidName is returned when a PAT is created with a blank name.
	ErrInvalidName = errors.New("pat: invalid name")

	// ErrInvalidExpiry is returned when a PAT is created with an expiry that
	// is not in the future.
	ErrInvalidExpiry = errors.New("pat: expiry must be in the future")

	// ErrPermissionDenied is returned when a token asks for a permission its
	// owner does not hold: a scope narrows, it never grants.
	ErrPermissionDenied = errors.New("pat: permission not held by the owner")

	// ErrInvalidRateLimit is returned when a token's budget is negative or
	// beyond MaxRateLimit.
	ErrInvalidRateLimit = errors.New("pat: invalid rate limit")

	// ErrRateLimited is returned when a token has spent its per-minute budget.
	ErrRateLimited = errors.New("pat: rate limited")
)
