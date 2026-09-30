package auth

import (
	"context"
	"sync"
	"time"
)

// Defaults applied by NewService when the matching Config field is zero.
const (
	// DefaultPreAuthTTL is the lifetime of a pending-2FA token.
	DefaultPreAuthTTL = 5 * time.Minute

	// DefaultPermCacheTTL is the lifetime of a cached permission set.
	DefaultPermCacheTTL = time.Minute

	// DefaultPasswordMinLen is the minimum password length in characters
	// (bytes) enforced by ValidatePasswordPolicy.
	DefaultPasswordMinLen = 12

	// DefaultMaxTwoFAAttempts is the number of wrong second-factor codes
	// tolerated per user before the pending pre-auth token is destroyed.
	DefaultMaxTwoFAAttempts = 5

	// DefaultCeremonyTTL is how long a WebAuthn ceremony stays valid in a
	// CeremonyStore.
	DefaultCeremonyTTL = 5 * time.Minute

	// MaxPasswordBytes is the longest password accepted: bcrypt ignores (or
	// rejects) input beyond 72 bytes.
	MaxPasswordBytes = 72
)

// twoFAKeyPrefix namespaces the per-user second-factor attempt limiter key.
const twoFAKeyPrefix = "2fa:"

// Ceremony ID prefixes keep a login ceremony from being replayed as a
// registration one and vice versa.
const (
	ceremonyIDPrefixLogin    = "wa-login:"
	ceremonyIDPrefixRegister = "wa-reg:"
)

// sealedSecretPrefix marks a TOTP secret encrypted by a SecretBox, so legacy
// plaintext secrets keep working after a SecretBox is configured.
const sealedSecretPrefix = "enc:v1:"

// TOTPReplayGuard is an OPTIONAL port that makes each accepted TOTP code
// single-use within its validity window. It is type-asserted on the
// PreAuthStore given to NewService, or supplied via Extensions; when absent, a
// code can be replayed while its time step is valid (today's behavior).
type TOTPReplayGuard interface {
	// ClaimTOTPCode atomically records that userID used code. It returns
	// claimed=false when the same user/code pair was already claimed.
	ClaimTOTPCode(ctx context.Context, userID, code string) (claimed bool, err error)
}

// PermCacheInvalidator is an OPTIONAL extension of PermCachePort, implemented
// by caches that can drop every cached permission set at once. It is
// type-asserted on the PermCachePort given to NewService.
type PermCacheInvalidator interface {
	// InvalidateAll drops every cached permission set.
	InvalidateAll(ctx context.Context) error
}

// AttemptCounter is an OPTIONAL extension of AttemptLimiter that exposes the
// current failure count, letting the service enforce Config.MaxTwoFAAttempts
// independently of the limiter's own threshold. Type-asserted on the limiter.
type AttemptCounter interface {
	// Attempts returns the recorded failure count for key (0 when none).
	Attempts(ctx context.Context, key string) (int, error)
}

// CeremonyStore is an OPTIONAL port that makes WebAuthn ceremonies
// single-use and server-held. When configured (via Extensions), Begin*
// persists the ceremony and stamps its ID; Finish* consumes it by ID, taking
// the state and user from the store rather than trusting the caller.
type CeremonyStore interface {
	// SaveCeremony stores the ceremony under id for ttl.
	SaveCeremony(ctx context.Context, id, userID string, state []byte, ttl time.Duration) error

	// TakeCeremony atomically returns and deletes the ceremony. ok=false when
	// absent, expired, or already consumed.
	TakeCeremony(ctx context.Context, id string) (userID string, state []byte, ok bool, err error)
}

// SecretBox is an OPTIONAL port encrypting TOTP secrets at rest. The AES-GCM
// implementation lives in auth/totp. Secrets written while a box is configured
// carry a version prefix; unprefixed (legacy) secrets are read as plaintext.
type SecretBox interface {
	// Seal encrypts plain into a printable string.
	Seal(plain string) (string, error)

	// Open reverses Seal.
	Open(sealed string) (string, error)
}

// Extensions bundles the optional ports. The zero value changes nothing.
type Extensions struct {
	TOTPReplayGuard TOTPReplayGuard
	CeremonyStore   CeremonyStore
	SecretBox       SecretBox
}

// TOTPVerifier verifies a TOTP code for a user, applying replay protection
// when a TOTPReplayGuard is configured. It is deliberately not part of
// Authenticator; *Service implements it and callers type-assert.
type TOTPVerifier interface {
	// VerifyTOTPCode checks code against secret (as stored, possibly sealed)
	// and, when valid, claims it so it cannot be reused. Use it for the
	// enable-TOTP confirmation step.
	VerifyTOTPCode(ctx context.Context, userID, secret, code string) (bool, error)
}

// TOTPSecretSealer encrypts a TOTP secret for storage (no-op without a
// SecretBox). Type-asserted on *Service by callers.
type TOTPSecretSealer interface {
	SealTOTPSecret(secret string) (string, error)
}

// BackupCodeRegenerator replaces a user's recovery codes without disabling
// TOTP. Type-asserted on *Service by callers.
type BackupCodeRegenerator interface {
	// RegenerateBackupCodes generates and stores a fresh set and returns the
	// raw codes (show once). Returns ErrTOTPNotEnabled when the user has no
	// TOTP enabled.
	RegenerateBackupCodes(ctx context.Context, userID string) ([]string, error)
}

// PermCacheAllInvalidator drops every cached permission set. Call it after
// role/permission mutations (SetRolePermission, RemoveRolePermission,
// UpdateRole, DeleteRole). Type-asserted on *Service by callers.
//
// Invalidation is best-effort: the mutation is already committed, so callers
// should log a failure (or join it into the returned error) rather than
// roll back or report the mutation as failed; the TTL bounds staleness.
type PermCacheAllInvalidator interface {
	InvalidateAllPermCache(ctx context.Context) error
}

// dummyVerifier lazily derives a real hash at the configured cost so the
// unknown-email path can spend the same time as a real verification.
type dummyVerifier struct {
	hash string
	once sync.Once
}

// WithExtensions returns a copy of s with the non-nil optional ports in ext
// applied. Call it while wiring, before the Service is shared.
func (s *Service) WithExtensions(ext Extensions) *Service {
	c := *s
	if ext.TOTPReplayGuard != nil {
		c.replay = ext.TOTPReplayGuard
	}
	if ext.CeremonyStore != nil {
		c.ceremonies = ext.CeremonyStore
	}
	if ext.SecretBox != nil {
		c.box = ext.SecretBox
	}
	return &c
}

// verify spends one hash verification against a throwaway hash and discards
// the outcome. The hash is derived on first use from the real hasher.
func (d *dummyVerifier) verify(h PasswordHasher, password string) {
	d.once.Do(func() {
		d.hash, _ = h.Hash(generateToken(TokenLength))
	})
	_ = h.Verify(password, d.hash)
}

// withDefaults returns cfg with zero-valued fields replaced by their defaults.
func (cfg Config) withDefaults() Config {
	if cfg.PreAuthTTL <= 0 {
		cfg.PreAuthTTL = DefaultPreAuthTTL
	}
	if cfg.PermCacheTTL <= 0 {
		cfg.PermCacheTTL = DefaultPermCacheTTL
	}
	if cfg.PasswordMinLen == 0 {
		cfg.PasswordMinLen = DefaultPasswordMinLen
	}
	if cfg.MaxTwoFAAttempts <= 0 {
		cfg.MaxTwoFAAttempts = DefaultMaxTwoFAAttempts
	}
	if cfg.CeremonyTTL <= 0 {
		cfg.CeremonyTTL = DefaultCeremonyTTL
	}
	return cfg
}
