package auth

import (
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

	// MaxPasswordBytes is the longest password accepted when the hasher does not
	// say otherwise (see PasswordLengthLimiter): bcrypt ignores (or rejects)
	// input beyond 72 bytes.
	MaxPasswordBytes = 72
)

// Ceremony ID prefixes keep a login ceremony from being replayed as a
// registration one and vice versa.
const (
	ceremonyIDPrefixLogin    = "wa-login:"
	ceremonyIDPrefixRegister = "wa-reg:"
)

// sealedSecretPrefix marks a TOTP secret encrypted by a SecretBox, so legacy
// plaintext secrets keep working after a SecretBox is configured. The number
// after "v" is the key version (enc:v1: is the first and, for a box without
// versions, the only one).
const sealedSecretPrefix = "enc:v"

// Extensions bundles the optional ports. The zero value changes nothing.
type Extensions struct {
	TOTPReplayGuard TOTPReplayGuard
	CeremonyStore   CeremonyStore
	SecretBox       SecretBox
	// Challenge verifies the proof a client presents once Config.StepUpAfter
	// wrong passwords have been spent for its address; nil disables the step-up
	// challenge. See Config.StepUpAfter.
	Challenge ChallengeVerifier
	// Accounts backs the linked-account half of the sign-in-methods view. Nil
	// keeps the view password-and-passkeys only, which is the case until a
	// consumer enables federated sign-in.
	Accounts AccountStore
	// TrustedDevices remembers the browsers a user chose for the second factor;
	// nil disables remembered devices.
	TrustedDevices TrustedDeviceStore
	// Entry decides whether a user may enter the application the call acts for.
	// When set, every sign-in and every refresh asks it first; nil keeps the
	// pre-membership behavior. tenancy.Service.CanEnter satisfies it.
	Entry EntryChecker
	// SessionScope decides whether a credential is shared with the other
	// applications of the pool. Nil keeps every credential application-scoped.
	// tenancy.Service satisfies it.
	SessionScope SessionScope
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
	if ext.Challenge != nil {
		c.challenge = ext.Challenge
	}
	if ext.Accounts != nil {
		c.accounts = ext.Accounts
	}
	if ext.TrustedDevices != nil {
		c.trusted = ext.TrustedDevices
	}
	if ext.Entry != nil {
		c.entryCheck = ext.Entry
	}
	if ext.SessionScope != nil {
		c.sessionScope = ext.SessionScope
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
