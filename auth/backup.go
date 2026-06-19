package auth

import "context"

// BackupCodeStore persists hashed TOTP recovery codes.
// Raw codes are generated and shown to the user exactly once; only their
// SHA-256 hashes are stored here.
type BackupCodeStore interface {
	// Create stores len(hashes) backup codes for userID.
	// Any previous codes for userID should be deleted before calling Create
	// to avoid confusion. Deletion is the caller's responsibility.
	Create(ctx context.Context, userID string, hashes []string) error

	// FindByHash retrieves the backup code record whose hash matches.
	// Returns ErrNotFound when no match exists for the given user.
	FindByHash(ctx context.Context, userID, hash string) (BackupCode, error)

	// MarkUsed stamps the backup code identified by id as consumed.
	// A used code must not be accepted again — check UsedAt before calling.
	MarkUsed(ctx context.Context, id string) error

	// DeleteAllForUser removes every backup code for userID.
	// Called when TOTP is disabled to clean up stale codes.
	DeleteAllForUser(ctx context.Context, userID string) error
}
