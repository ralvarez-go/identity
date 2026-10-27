package auth

import (
	"context"
	"errors"
	"time"
)

const (
	// MinEmailCodeLength is the fewest digits an email code may have: fewer is
	// guessable inside any attempt limit.
	MinEmailCodeLength = 4
	// MaxEmailCodeLength is the most digits an email code may have: more does not
	// fit what a person types from a mail.
	MaxEmailCodeLength = 10
)

// ErrEmailCodeLength is returned by IssueEmailCode for a length outside
// MinEmailCodeLength..MaxEmailCodeLength.
var ErrEmailCodeLength = errors.New("auth: email code length out of range")

// EmailCodeAuthenticator is implemented by *Service. It issues and checks the
// short codes a user signs in with after receiving them by mail. A code is too
// small to look up by its hash alone, as a link token is: two users could hold
// the same one, and the stored hash is unique. The hash is salted with the
// user id, so the code is checked for a user found by address, and guessing is
// bounded per address. Callers type-assert, as for the other optional
// capabilities.
type EmailCodeAuthenticator interface {
	// IssueEmailCode revokes the user's earlier unused codes and returns a new
	// numeric code of length digits that expires after ttl. It returns
	// ErrEmailCodeLength for a length outside MinEmailCodeLength..MaxEmailCodeLength.
	IssueEmailCode(ctx context.Context, userID string, length int, ttl time.Duration) (code string, err error)

	// VerifyEmailCode checks code for the account with that address and, when it
	// is right, spends it and returns the user's id. Every attempt is counted
	// against the address (known or not, so an unknown address fails the same way
	// and the same number of times) before it is checked; more than maxAttempts
	// wrong tries in the limiter's window is ErrLockedOut and revokes the
	// outstanding code. A wrong code, or an unknown address, is ErrTokenInvalid.
	VerifyEmailCode(ctx context.Context, email, code string, maxAttempts int) (userID string, err error)
}
