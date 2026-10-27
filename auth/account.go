package auth

import (
	"context"
	"time"
)

// Account is one external identity linked to a user: "this user is this
// subject at that provider" (ADR 0002). Provider tokens are not stored by
// default; when a consumer enables it, SealedTokens carries them sealed with a
// SecretBox in the enc:v<N>: form used for TOTP secrets (N is the key version), and empty means nothing
// was stored.
type Account struct {
	CreatedAt     time.Time
	LastUsedAt    *time.Time
	ID            string
	UserID        string
	PoolID        string
	Provider      string
	Subject       string
	Email         string
	SealedTokens  string
	EmailVerified bool
}

// AccountStore persists external identities.
//
// store takes the pool from the context (package scope), so the same provider
// subject can belong to a different user in each pool, and a caller of one
// pool cannot read or unlink another pool's accounts.
//
//nolint:interfacebloat // the five operations are one persistence capability; splitting it would break the port Accounts are pool-scoped: the
type AccountStore interface {
	// SaveAccount links an account. It returns ErrAccountAlreadyLinked when
	// the provider subject is already linked in the pool.
	SaveAccount(ctx context.Context, a Account) (Account, error)

	// FindAccountBySubject returns the account for a provider subject in the
	// context's pool, or ErrAccountNotFound.
	FindAccountBySubject(ctx context.Context, provider, subject string) (Account, error)

	// ListAccountsByUser returns the user's linked accounts in the context's
	// pool, ordered by provider.
	ListAccountsByUser(ctx context.Context, userID string) ([]Account, error)

	// DeleteAccount unlinks one account, scoped to its owner and pool. An
	// unknown or foreign id reports ErrAccountNotFound.
	DeleteAccount(ctx context.Context, userID, id string) error

	// TouchAccountLastUsed records that the account signed a user in. It is
	// best-effort: callers must not fail a sign-in over this write failing.
	TouchAccountLastUsed(ctx context.Context, id string) error
}
