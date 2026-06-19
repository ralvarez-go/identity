package totp

const (
	// BackupCodeLength is the length of each generated backup code.
	BackupCodeLength = 8

	// BackupCodeAlphabet defines the character set for backup codes.
	BackupCodeAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// TOTPPeriod is the time window for TOTP in seconds (RFC 6238 standard).
	TOTPPeriod = 30
)
