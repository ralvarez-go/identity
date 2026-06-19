package auth

import "context"

// BackupCodeStore persists hashed TOTP recovery codes.
// Raw codes are generated and shown to the user exactly once; only their
// SHA-256 hashes are stored here.
type BackupCodeStore interface {
	// SaveBackupCodes stores the hashed recovery codes for userID.
	// Call DeleteAllBackupCodes before SaveBackupCodes when replacing an
	// existing set — deletion is the caller's responsibility.
	SaveBackupCodes(ctx context.Context, userID string, hashes []string) error

	// FindBackupCodeByHash retrieves the backup code record whose hash matches
	// for the given user. Returns ErrNotFound when no match exists.
	FindBackupCodeByHash(ctx context.Context, userID, hash string) (BackupCode, error)

	// MarkBackupCodeUsed stamps the backup code identified by id as consumed.
	// A used code must not be accepted again — check UsedAt before calling.
	MarkBackupCodeUsed(ctx context.Context, id string) error

	// DeleteAllBackupCodes removes every backup code for userID.
	// Called when TOTP is disabled to clean up stale codes.
	DeleteAllBackupCodes(ctx context.Context, userID string) error
}
