package auth

import "context"

const (
	// OTTEmailVerification is issued when a new user registers and must confirm their email.
	OTTEmailVerification OTTKind = "email_verification"

	// OTTPasswordReset is issued when a user requests a forgotten-password flow.
	OTTPasswordReset OTTKind = "password_reset"

	// OTTEmailChange is issued when a user requests an email address change and
	// must verify ownership of the new address.
	OTTEmailChange OTTKind = "email_change"

	// OTTMagicLink is issued when a user asks to sign in with a link mailed to
	// their address.
	OTTMagicLink OTTKind = "magic_link"

	// OTTEmailCode is issued when a user asks to sign in with a short code mailed
	// to their address. Its hash is salted with the user id, see IssueEmailCode.
	OTTEmailCode OTTKind = "email_code"
)

// OTTKind identifies the purpose of a one-time token, allowing the same
// store table to hold tokens for different flows without confusion.
type OTTKind string

// OTTStore persists single-use tokens for email verification and password reset.
// Only SHA-256 hashes are stored; raw token values travel via email and are
// never persisted to the database.
type OTTStore interface {
	// SaveOTT persists a new one-time token. t.Hash must be set; t.Raw is ignored.
	SaveOTT(ctx context.Context, t OneTimeToken) error

	// FindOTTByHash retrieves the token whose hash and kind both match.
	// Returns ErrNotFound when the hash is unknown or the kind does not match.
	FindOTTByHash(ctx context.Context, hash string, kind OTTKind) (OneTimeToken, error)

	// MarkOTTUsed atomically stamps the token identified by id with the
	// current time, preventing replay. Returns ErrTokenUsed when no unused
	// token matches id (already consumed, or unknown), so two concurrent
	// consumers of one token cannot both succeed.
	MarkOTTUsed(ctx context.Context, id string) error
}

// OTTRevoker is an OPTIONAL extension of OTTStore, type-asserted by
// Service.RevokeOTTs. auth/postgres.Store implements it.
type OTTRevoker interface {
	// RevokeOTTsByUser marks every unused one-time token of userID and kind as
	// used, so none of them can be consumed afterwards. Idempotent.
	RevokeOTTsByUser(ctx context.Context, userID string, kind OTTKind) error
}
