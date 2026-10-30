package auth

import (
	"context"
	"strings"

	"github.com/ralvarezdev/identity/v2/scope"
)

// Limiter key namespaces. They keep a password-login counter (keyed by address
// and client IP) from colliding with a per-user second-factor counter (keyed by
// user ID).
const (
	twoFAKeyPrefix = "2fa:"
	loginKeyPrefix = "login:"
	// stepUpKeyPrefix namespaces the per-address budget of unproven login
	// failures, counted across every client IP. It is what a step-up challenge
	// refills, so it must not collide with the per-IP lockout counters.
	stepUpKeyPrefix = "stepup:"
	// loginKeySeparator joins the address and the client IP in a login key. A
	// client IP never contains it, so the pair cannot collide with another.
	loginKeySeparator = "|"
)

// loginKey is the limiter key for a password login: the address, case-folded
// and trimmed so "Alice@x.io" and " alice@x.io " share one counter, and the
// client IP the attempt came from.
//
// The IP is what keeps a third party from locking an account out: with the
// address alone, anyone who knows it could spend the failure budget from
// anywhere and leave the owner out until the window ends. The IP must be
// trustworthy (behind a proxy, only the proxy's forwarding header counts), or
// an attacker rotates it and the key with it. An empty IP falls back to the
// address alone, the account-wide counter of earlier versions.
func loginKey(ctx context.Context, email, ip string) string {
	key := poolPrefix(ctx, loginKeyPrefix) + foldAddress(email)
	if ip == "" {
		return key
	}

	return key + loginKeySeparator + ip
}

// twoFAKey is the limiter key for a user's second-factor attempts.
func twoFAKey(userID string) string {
	return twoFAKeyPrefix + userID
}

// stepUpKey is the limiter key for an address's unproven login failures across
// every client IP: the budget Config.StepUpAfter lets it spend before a step-up
// challenge is demanded. It is folded like loginKey so the case variants of one
// address share it.
func stepUpKey(ctx context.Context, email string) string {
	return poolPrefix(ctx, stepUpKeyPrefix) + foldAddress(email)
}

// foldAddress is the form the limiter keys use for an address: trimmed and
// lower-cased, so the case and whitespace variants of one address share a
// budget. It is a key rule, not the stored canonical form — identity's root
// canonicalizes with the email kit before calling the service — and it does not
// validate: a caller must be able to spend a guess on any string.
func foldAddress(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// poolPrefix namespaces a limiter prefix by the context's pool, so the same
// address in two pools has two budgets and one pool cannot lock out another.
// The default pool keeps the plain prefix, so a single-pool deployment keeps its
// counters. A pooled prefix swaps the trailing ":" for "@<pool>:", which no
// plain prefix plus an address can equal, whatever string a caller submits.
func poolPrefix(ctx context.Context, prefix string) string {
	pool := scope.Pool(ctx)
	if pool == scope.DefaultPoolID {
		return prefix
	}

	return strings.TrimSuffix(prefix, ":") + "@" + pool + ":"
}
