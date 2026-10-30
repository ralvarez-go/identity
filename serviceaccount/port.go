package serviceaccount

import (
	"context"
	"time"
)

// Reader is the query half of the persistence port.
type Reader interface {
	// GetByClientID returns the record, or ErrNotFound.
	GetByClientID(ctx context.Context, clientID string) (Record, error)
	// List returns one keyset page of an application's non-revoked accounts,
	// ordered by id.
	List(ctx context.Context, appID string, page Page) ([]Account, error)
}

// Writer is the mutating half of the persistence port.
type Writer interface {
	// Insert stores a new record, or returns ErrUnknownApplication.
	Insert(ctx context.Context, rec Record) (Account, error)
	// SetSecretHash replaces the stored digest, or returns ErrNotFound.
	SetSecretHash(ctx context.Context, id, secretHash string) error
	// Revoke marks the account revoked; revoking twice is not an error, an
	// unknown id is ErrNotFound.
	Revoke(ctx context.Context, id string) error
}

// UsageRecorder records account usage.
type UsageRecorder interface {
	// TouchLastUsed records a successful authentication, best-effort.
	TouchLastUsed(ctx context.Context, id string, at time.Time) error
}

// Repository is the full persistence port. The Postgres adapter in
// serviceaccount/postgres implements it.
type Repository interface {
	Reader
	Writer
	UsageRecorder
}

// OverlapRotator is an optional capability of a repository: rotating a secret while the
// previous one keeps working for a while.
type OverlapRotator interface {
	// SetSecretHashKeepPrevious stores newHash and keeps the current digest as the
	// previous one, valid until until, or returns ErrNotFound.
	SetSecretHashKeepPrevious(ctx context.Context, id, newHash string, until time.Time) error
}

// ApplicationRevoker is an optional capability of a repository: revoking every account
// of an application at once.
type ApplicationRevoker interface {
	// RevokeApplication revokes the live accounts of appID in the pool on the context
	// and returns how many it revoked.
	RevokeApplication(ctx context.Context, appID string) (int, error)
}

// Prefixer is an optional capability of a repository: moving accounts with a legacy
// client id to the pool-prefixed form.
type Prefixer interface {
	// ListUnprefixed returns one keyset page of the pool's live accounts whose client
	// id has no pool prefix, ordered by id.
	ListUnprefixed(ctx context.Context, page Page) ([]Account, error)
	// SetClientID gives the live account the new client id and keeps oldClientID as its
	// legacy id until legacyUntil. It is ErrNotFound when the account no longer has oldClientID.
	SetClientID(ctx context.Context, id, oldClientID, newClientID string, legacyUntil time.Time) error
}
