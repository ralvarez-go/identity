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
