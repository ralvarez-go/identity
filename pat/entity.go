// Package pat models Personal Access Tokens (PATs) — long-lived Bearer
// credentials that resolve to the same auth.Claims{UserID} a cookie session
// does, so downstream authorization works unchanged.
//
// The raw token is shown to its owner exactly once, at creation. Only its
// SHA-256 hash and a short display prefix are ever persisted, so a leaked
// database dump cannot be replayed against an API.
package pat

import "time"

// PersonalAccessToken is one issued PAT record. The raw token is never part of
// it and cannot be re-derived from a stored row — only TokenHash is kept.
type PersonalAccessToken struct {
	ExpiresAt   *time.Time
	RevokedAt   *time.Time
	LastUsedAt  *time.Time
	CreatedAt   time.Time
	ID          string
	UserID      string
	Name        string
	TokenHash   string
	TokenPrefix string
}

// Check reports whether the token may authenticate a request at now. It
// returns ErrRevoked or ErrExpired, or nil when the token is usable. A token
// is expired from the instant ExpiresAt is reached, matching the
// access-token rule (expires_at > now).
func (t PersonalAccessToken) Check(now time.Time) error {
	if t.RevokedAt != nil {
		return ErrRevoked
	}
	if t.ExpiresAt != nil && !t.ExpiresAt.After(now) {
		return ErrExpired
	}
	return nil
}
