package pat

import (
	"context"
	"time"
)

// InsertParams carries the fields required to create a new PAT record. The
// raw token is never stored — only its hash and display prefix are.
type InsertParams struct {
	ExpiresAt   *time.Time
	ID          string
	UserID      string
	AppID       string
	Name        string
	TokenHash   string
	TokenPrefix string
	Scope       Scope
	// Permissions narrows the token to these permission codes; empty keeps the
	// owner's full set.
	Permissions []string
	// RateLimit is the token's own budget in requests per minute; zero means
	// none.
	RateLimit int
}

// Writer is the mutating half of the PAT persistence port.
type Writer interface {
	// Insert persists a new PAT record and returns the stored row.
	Insert(ctx context.Context, p InsertParams) (PersonalAccessToken, error)

	// Revoke marks a PAT revoked. It is scoped to userID so a caller can only
	// revoke their own tokens; a foreign or already-revoked PAT yields
	// ErrNotFound.
	Revoke(ctx context.Context, id, userID string) error

	// RevokeAllForUser revokes every non-revoked PAT owned by userID. It is
	// idempotent: a user with none (or all already revoked) is not an error.
	RevokeAllForUser(ctx context.Context, userID string) error
}

// LastUsedRecorder records PAT usage.
type LastUsedRecorder interface {
	// TouchLastUsed records that a PAT authenticated a request. Best-effort:
	// callers must not fail a request over this write failing.
	TouchLastUsed(ctx context.Context, id string) error
}

// Reader is the query half of the PAT persistence port.
type Reader interface {
	// GetByHash looks up a PAT by its token hash for the Bearer path. It
	// returns ErrNotFound, ErrRevoked or ErrExpired as appropriate; callers
	// must treat all three as "reject this request".
	GetByHash(ctx context.Context, tokenHash string) (PersonalAccessToken, error)

	// ListByUser returns the user's non-revoked PATs, newest first.
	ListByUser(ctx context.Context, userID string) ([]PersonalAccessToken, error)
}

// Repository is the full PAT persistence port. The Postgres adapter in
// pat/postgres implements it.
type Repository interface {
	Writer
	Reader
	LastUsedRecorder
}

// PoolCredentialRevoker is the optional capability of a PAT store to revoke every token a
// pool holds, shared or not, when the pool is suspended.
type PoolCredentialRevoker interface {
	// RevokeAllByPool revokes every personal access token of poolID.
	RevokeAllByPool(ctx context.Context, poolID string) error
}
