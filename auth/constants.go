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

// Error message prefixes for wrapping domain errors.
const (
	ErrPrefixGenerate = "auth: generate"
	ErrPrefixSign     = "auth: sign"
	ErrPrefixFind     = "auth: find"
	ErrPrefixSave     = "auth: save"
	ErrPrefixCheck    = "auth: check"
	ErrPrefixList     = "auth: list"
	ErrPrefixMark     = "auth: mark"
	ErrPrefixRevoke   = "auth: revoke"
	ErrPrefixConsume  = "auth: consume"
	ErrPrefixIssue    = "auth: issue"
	ErrPrefixSet      = "auth: set"
	ErrPrefixGet      = "auth: get"
	ErrPrefixRotate   = "auth: rotate"
)
