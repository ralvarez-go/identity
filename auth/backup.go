package auth

import "context"

// BackupCodeWriter creates, consumes, and clears backup codes.
type BackupCodeWriter interface {
	// SaveBackupCodes stores the hashed recovery codes for userID, replacing
	// any codes already stored for that user in a single atomic step, so
	// re-running a pending TOTP setup never accumulates stale codes.
	SaveBackupCodes(ctx context.Context, userID string, hashes []string) error

	// MarkBackupCodeUsed atomically stamps the backup code identified by id as
	// consumed. Returns ErrBackupCodeInvalid when no unused code matches id
	// (already consumed, or unknown), so two concurrent attempts with one code
	// cannot both succeed.
	MarkBackupCodeUsed(ctx context.Context, id string) error

	// DeleteAllBackupCodes removes every backup code for userID.
	// Called when TOTP is disabled to clean up stale codes.
	DeleteAllBackupCodes(ctx context.Context, userID string) error
}

// BackupCodeReader retrieves backup codes.
type BackupCodeReader interface {
	// FindBackupCodeByHash retrieves the backup code record whose hash matches
	// for the given user. Returns ErrNotFound when no match exists.
	FindBackupCodeByHash(ctx context.Context, userID, hash string) (BackupCode, error)
}

// BackupCodeStore persists hashed TOTP recovery codes.
// Raw codes are generated and shown to the user exactly once; only their
// SHA-256 hashes are stored here.
type BackupCodeStore interface {
	BackupCodeWriter
	BackupCodeReader
}
