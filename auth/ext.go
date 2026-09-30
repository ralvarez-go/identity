package auth

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Defaults applied by NewService when the matching Config field is zero.
const (
	// DefaultPreAuthTTL is the lifetime of a pending-2FA token.
	DefaultPreAuthTTL = 5 * time.Minute

	// DefaultPermCacheTTL is the lifetime of a cached permission set.
	DefaultPermCacheTTL = time.Minute

	// DefaultPasswordMinLen is the minimum password length enforced by
	// ValidatePasswordPolicy. It is measured in BYTES of the UTF-8 encoding,
	// not characters: a multi-byte character counts once per byte.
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

// Limiter key namespaces. They keep a password-login counter (keyed by email)
// from colliding with a per-user second-factor counter (keyed by user ID).
const (
	twoFAKeyPrefix = "2fa:"
	loginKeyPrefix = "login:"
)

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
// code can be replayed while its time step is valid (today's behavior, and a
// warning is logged once on first use).
type TOTPReplayGuard interface {
	// ClaimTOTPCode atomically records that userID used code. It returns
	// claimed=false when the same user/code pair was already claimed. The
	// service passes the code already normalized (see normalizeTOTPCode: six
	// ASCII digits, no padding), so implementations can key on it verbatim.
	ClaimTOTPCode(ctx context.Context, userID, code string) (claimed bool, err error)
}

// PermCacheEpoch is an OPTIONAL extension of PermCachePort that closes the
// stale-set race: a permission set read from the database just before an
// invalidation must not be written back after it. The service captures the
// epoch BEFORE the database read (GetWithEpoch) and stores with SetIfEpoch,
// which only writes while the epoch is unchanged. The epoch is opaque; it must
// change on Invalidate(userID) and on InvalidateAll. Type-asserted on the
// PermCachePort given to NewService.
type PermCacheEpoch interface {
	// GetWithEpoch is Get plus the current epoch, which is returned even on a
	// miss.
	GetWithEpoch(ctx context.Context, userID string) (perms []string, ok bool, epoch string, err error)

	// SetIfEpoch stores perms only when the epoch still equals epoch, and
	// reports whether it did.
	SetIfEpoch(
		ctx context.Context,
		userID string,
		perms []string,
		ttl time.Duration,
		epoch string,
	) (stored bool, err error)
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

// AttemptIncrementer is an OPTIONAL extension of AttemptLimiter that
// atomically increments the failure counter and returns the new count. The
// service uses it to count second-factor attempts BEFORE validating a code, so
// parallel guesses cannot exceed Config.MaxTwoFAAttempts. Without it the
// service falls back to check / validate / RecordFailure, which is racy.
// Type-asserted on the limiter.
type AttemptIncrementer interface {
	// IncrementAttempts atomically records one attempt for key (arming the
	// window on the first) and returns the resulting count.
	IncrementAttempts(ctx context.Context, key string) (int, error)
}

// CeremonyStore is an OPTIONAL port that makes WebAuthn ceremonies
// single-use and server-held. When configured (via Extensions), Begin*
// persists the ceremony and stamps its ID; Finish* consumes it by ID, taking
// the state and user from the store rather than trusting the caller.
//
// WITHOUT a CeremonyStore the ceremony (challenge state and user) is held by
// the CALLER between Begin* and Finish*: by default it is unsigned,
// replayable within the adapter's timeout, and a client that controls it can
// downgrade UserVerification. That legacy caller-held mode is DEPRECATED: it
// keeps working, but configure a CeremonyStore in production (enforce it with
// Config.RequireCeremonyStore and Service.Validate), or at least set
// Config.CeremonySigningKey so the state is HMAC-signed and tampering is
// rejected. A warning is logged once when a WebAuthn ceremony starts without
// a store.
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
//
// The hash is derived at the hasher's CURRENT cost. Accounts whose stored hash
// was made with a different (legacy) cost verify in a different time, so the
// unknown-email path equalizes timing only against current-cost accounts.
type dummyVerifier struct {
	hash string
	mu   sync.Mutex
}

// warnings makes the once-per-Service configuration warnings shared across
// the copies WithExtensions returns.
type warnings struct {
	webauthnNoCeremonies sync.Once
	totpNoReplayGuard    sync.Once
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
// A failed derivation is retried on the next call rather than cached.
func (d *dummyVerifier) verify(h PasswordHasher, password string) {
	_ = h.Verify(password, d.dummyHash(h))
}

// dummyHash returns the throwaway hash, deriving it while it is still empty.
func (d *dummyVerifier) dummyHash(h PasswordHasher) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.hash == "" {
		d.hash, _ = h.Hash(generateToken(TokenLength))
	}
	return d.hash
}

// warnWebAuthnWithoutCeremonies logs once per Service that WebAuthn runs
// without a CeremonyStore. It fires lazily, on the first ceremony, because the
// CeremonyStore is wired after NewService via WithExtensions.
func (s *Service) warnWebAuthnWithoutCeremonies() {
	if s.ceremonies != nil || s.webauthn == nil || s.warned == nil {
		return
	}
	if s.ceremonySigningActive() {
		return
	}
	s.warned.webauthnNoCeremonies.Do(func() {
		slog.Warn("auth: WebAuthn configured without a CeremonyStore; ceremonies are caller-held, " +
			"unsigned and replayable, and UserVerification can be downgraded by the client. " +
			"Wire a CeremonyStore via WithExtensions (and set Config.RequireCeremonyStore), " +
			"or at least set Config.CeremonySigningKey; this legacy mode is deprecated")
	})
}

// warnTOTPWithoutReplayGuard logs once per Service that TOTP codes are
// replayable because no TOTPReplayGuard is configured.
func (s *Service) warnTOTPWithoutReplayGuard() {
	if s.replay != nil || s.warned == nil {
		return
	}
	s.warned.totpNoReplayGuard.Do(func() {
		slog.Warn("auth: no TOTPReplayGuard configured; a TOTP code can be replayed while its time step is valid")
	})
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
