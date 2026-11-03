package auth

import (
	"fmt"
	"time"
)

// LockedOutError is ErrLockedOut with how long the caller has to wait: the rest
// of the attempt window for its address and client IP. Transport layers turn the
// duration into a Retry-After (HTTP) or a RetryInfo (gRPC) instead of leaving the
// client to guess.
//
// errors.Is(err, ErrLockedOut) still matches, so every classifier that already
// answers a lockout keeps working.
type LockedOutError struct {
	// Wait is the time left in the window. It is never negative; zero means the
	// limiter could not say.
	Wait time.Duration
}

// Error implements error.
func (e *LockedOutError) Error() string {
	if e.Wait <= 0 {
		return "auth: too many failed attempts"
	}

	return fmt.Sprintf("auth: too many failed attempts; retry in %s", e.Wait.Round(time.Second))
}

// Unwrap returns ErrLockedOut, so the sentinel keeps matching.
func (e *LockedOutError) Unwrap() error {
	return ErrLockedOut
}

// RetryAfter is the time left in the window, zero when unknown.
func (e *LockedOutError) RetryAfter() time.Duration {
	if e.Wait < 0 {
		return 0
	}

	return e.Wait
}
