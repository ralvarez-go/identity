package auth

import "strings"

// Limiter key namespaces. They keep a password-login counter (keyed by email)
// from colliding with a per-user second-factor counter (keyed by user ID).
const (
	twoFAKeyPrefix = "2fa:"
	loginKeyPrefix = "login:"
)

// loginKey is the limiter key for password logins, case-folded and trimmed so
// "Alice@x.io" and " alice@x.io " share one counter.
func loginKey(email string) string {
	return loginKeyPrefix + strings.ToLower(strings.TrimSpace(email))
}

// twoFAKey is the limiter key for a user's second-factor attempts.
func twoFAKey(userID string) string { return twoFAKeyPrefix + userID }
