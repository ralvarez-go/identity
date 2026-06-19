package auth

// TOTPPort generates and validates time-based one-time passwords.
// The concrete adapter in auth/totp/ uses github.com/pquerna/otp.
type TOTPPort interface {
	// GenerateKey creates a new TOTP key for the given issuer and account name.
	// Returns the base32-encoded secret and a otpauth:// URL for QR rendering.
	GenerateKey(issuer, accountName string) (secret, qrURL string, err error)

	// ValidateCode checks whether code is a valid TOTP code for the given
	// base32 secret at the current time (with the standard ±1 step window).
	ValidateCode(secret, code string) bool

	// GenerateBackupCodes returns n cryptographically random alphanumeric
	// recovery codes. These are shown once and never stored raw.
	GenerateBackupCodes(n int) ([]string, error)
}
