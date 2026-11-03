// Package pat models Personal Access Tokens (PATs) — long-lived Bearer
// credentials that resolve to the same auth.Claims{UserID} a cookie session
// does, so downstream authorization works unchanged.
//
// The raw token is shown to its owner exactly once, at creation. Only its
// SHA-256 hash and a short display prefix are ever persisted, so a leaked
// database dump cannot be replayed against an API.
package pat

import (
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	// maxPermissions bounds how many codes one token narrows itself to.
	maxPermissions = 64
	// maxPermissionLen bounds one permission code, as auth.RoleCode and the
	// catalogs do.
	maxPermissionLen = 64
	// MaxRateLimit bounds a token's per-minute budget, so a typo cannot turn a
	// throttle into no throttle at all.
	MaxRateLimit = 60_000
)

const (
	// ScopeApplication is the default: only the application that created it
	// accepts the token.
	ScopeApplication Scope = "application"
	// ScopePool lets the other applications of the pool accept the token, when
	// the pool's pat_scope_max and the application's isolated flag allow it.
	ScopePool Scope = "pool"
)

// ErrInvalidPermission is returned when a permission scope is blank, too long,
// carries whitespace, or does not look like a code ("resource:action", with the
// optional "system:" first segment the catalogs use).
var ErrInvalidPermission = errors.New("pat: invalid permission")

// Scope is the reach a PAT was created with. A pool-scoped token is accepted by
// every application of the pool whose policy allows sharing and that is not
// isolated.
type Scope string

// PersonalAccessToken is one issued PAT record. The raw token is never part of
// it and cannot be re-derived from a stored row — only TokenHash is kept.
type PersonalAccessToken struct {
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	CreatedAt  time.Time
	ID         string
	UserID     string
	PoolID     string
	// AppID is the application that created the token; Shared is true only for
	// a pool-scoped token in a pool that allows sharing.
	AppID       string
	Name        string
	TokenHash   string
	TokenPrefix string
	// Permissions is what the token is narrowed to: permission codes the owner
	// holds. Empty means every permission the owner's roles grant, which is the
	// behavior of a token created without scopes.
	Permissions []string
	// RateLimit is the token's own budget in requests per minute, spent by
	// AuthenticatePAT through Config.PATRateLimiter. Zero means no budget.
	RateLimit int
	Shared    bool
}

// ValidateRateLimit checks a token's budget: zero (none) or a positive value up
// to MaxRateLimit.
func ValidateRateLimit(perMinute int) error {
	if perMinute < 0 || perMinute > MaxRateLimit {
		return ErrInvalidRateLimit
	}

	return nil
}

// Allows reports whether the token may exercise code. An unscoped token allows
// whatever the owner holds (the caller still checks that); a scoped one allows
// only the codes it lists.
func (t PersonalAccessToken) Allows(code string) bool {
	if len(t.Permissions) == 0 {
		return true
	}

	return slices.Contains(t.Permissions, code)
}

// NormalizePermissions trims, drops blanks, refuses malformed codes and
// duplicates out. The result is sorted so a stored row and a request agree.
func NormalizePermissions(codes []string) ([]string, error) {
	if len(codes) > maxPermissions {
		return nil, ErrInvalidPermission
	}
	out := make([]string, 0, len(codes))
	seen := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		if !validPermission(trimmed) {
			return nil, ErrInvalidPermission
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	slices.Sort(out)

	return out, nil
}

// validPermission reports whether code looks like a permission code: segments of
// letters, digits, '-' and '_' separated by ':', no whitespace, bounded length.
func validPermission(code string) bool {
	if len(code) > maxPermissionLen || strings.ContainsAny(code, " \t\n") {
		return false
	}
	segments := strings.Split(code, ":")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if segment == "" {
			return false
		}
		for _, r := range segment {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}

	return true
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
