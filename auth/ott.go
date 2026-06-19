package auth

import "context"

// OTTKind identifies the purpose of a one-time token, allowing the same
// store table to hold tokens for different flows without confusion.
type OTTKind string

const (
	OTTEmailVerification OTTKind = "email_verification"
	OTTPasswordReset     OTTKind = "password_reset"
	OTTEmailChange       OTTKind = "email_change"
)

// OTTStore persists single-use tokens for email verification and password reset.
// Only hashes are stored; raw token values travel via email and are never persisted.
type OTTStore interface {
	// Create persists a new one-time token. t.Hash must be set; t.Raw is ignored.
	Create(ctx context.Context, t OneTimeToken) error

	// FindByHash retrieves the token whose hash matches the given kind.
	// Returns ErrNotFound when the hash is unknown.
	FindByHash(ctx context.Context, hash string, kind OTTKind) (OneTimeToken, error)

	// MarkUsed stamps the token identified by id with the current time,
	// preventing replay. Returns ErrNotFound when the id is unknown.
	MarkUsed(ctx context.Context, id string) error
}
