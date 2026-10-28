package auth

import (
	"errors"
	"time"
)

// ErrStaleSession is returned by RequireFresh when the last authentication is
// older than the action allows. Callers should re-authenticate the user.
var ErrStaleSession = errors.New("auth: session too old for this action")

// RequireFresh reports ErrStaleSession when the last authentication recorded
// in claims is older than maxAge. A non-positive maxAge disables the check.
//
// Claims minted by an impersonation (Actor set) are refused with
// ErrImpersonated whatever maxAge says: freshness proves the user just signed in,
// and an administrator acting as them did not.
//
// A zero AuthTime is stale: a token minted before the claim existed cannot
// prove how long ago the user signed in, so a sensitive action fails closed
// until the user signs in again.
func RequireFresh(claims Claims, maxAge time.Duration) error {
	if claims.Actor != "" {
		return ErrImpersonated
	}
	if maxAge <= 0 {
		return nil
	}
	if claims.AuthTime.IsZero() || time.Since(claims.AuthTime) > maxAge {
		return ErrStaleSession
	}

	return nil
}
