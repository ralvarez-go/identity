package auth

// TokenLength is the length of generated tokens in bytes, giving 256 bits of entropy when base64-encoded.
const TokenLength = 32

// Cryptographic algorithms.
const (
	// JWTAlgorithm is the symmetric method of the in-process Issuer. The
	// KeyedIssuer signs EdDSA instead (see auth/jwt).
	JWTAlgorithm  = "HS256" // HMAC-SHA256 signing method
	HashAlgorithm = "SHA-256"
)

// TOTP/2FA parameters.
const (
	TOTPIssuer             = "identity"
	DefaultBackupCodeCount = 10
	TOTPBackupCodeLength   = 8
	TOTPPeriodSeconds      = 30
	TOTPCodeDigits         = 6
)
