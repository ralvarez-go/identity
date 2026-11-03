package auth

import (
	"time"
)

// Result is returned by Authenticate. When NeedsTwoFA is true, Pair is
// nil and PreAuthToken must be passed to CompleteTwoFA along with the TOTP
// or backup code. When NeedsTwoFA is false, Pair holds the issued credentials.
// User is set whenever it is known — including when NeedsTwoFA is true — so a
// caller can authorize the account before the second factor is presented.
type Result struct {
	Pair         *TokenPair
	User         *UserInfo
	PreAuthToken string
	NeedsTwoFA   bool
}

// Config holds timing and policy parameters for the auth Service.
type Config struct {

	// CeremonySigningKeys is the versioned keyring for the same signature, for
	// rotation: Begin* signs with CeremonySigningKeyVersion and Finish*
	// verifies with the version the signature names. Versions are positive and
	// every key is at least MinSecretKeyBytes. CeremonySigningKey stays the key
	// of signatures that name no version (written before the keyring), so keep
	// it set until those ceremonies have expired, then drop it. A signature
	// naming a version missing from the keyring is rejected with
	// ErrCeremonyTampered. Ignored when a CeremonyStore is configured.
	CeremonySigningKeys map[int][]byte

	// BackupCodePeppers is the versioned keyring for the same HMAC, for
	// rotation: new codes are written as "h3:v<N>:" with
	// BackupCodePepperVersion, and a code stored under any version still in the
	// map keeps validating. Versions are positive and every key is at least
	// MinSecretKeyBytes. A one-way hash cannot be re-sealed, so keep the version
	// of an old code until it is used or regenerated. Empty (the default) falls
	// back to BackupCodePepper and then to the legacy SHA-256.
	BackupCodePeppers map[int][]byte

	// BackupCodePepper, when set (at least MinSecretKeyBytes bytes), makes new
	// backup codes be stored as "h2:" + hex(HMAC-SHA256(pepper, code)) instead
	// of an unsalted SHA-256, so a leaked table cannot be brute-forced offline
	// without the pepper. Validation tries the peppered form first, then the
	// legacy plain SHA-256, so existing codes keep working until regenerated.
	// Keep the pepper out of the database (environment or secret manager);
	// losing or changing it invalidates every peppered code. Zero keeps the
	// legacy hashing. See BackupCodePeppers for a versioned, rotatable keyring.
	BackupCodePepper []byte

	// CeremonySigningKey, when set (at least MinSecretKeyBytes bytes) and no
	// CeremonyStore is configured, makes Begin* sign the ceremony (kind, user,
	// state and expiry) with HMAC-SHA256 and Finish* reject missing, tampered
	// or expired state with ErrCeremonyTampered. A signed ceremony is still
	// caller-held and therefore replayable until it expires; a CeremonyStore
	// is stronger. Ignored when a CeremonyStore is configured.
	CeremonySigningKey []byte

	// BackupCodePepperVersion is the BackupCodePeppers version new codes are
	// written with. It must name a key in the map when the map is not empty.
	BackupCodePepperVersion int

	// CeremonySigningKeyVersion is the CeremonySigningKeys version new
	// ceremonies are signed with. It must name a key in the keyring.
	CeremonySigningKeyVersion int

	// PreAuthTTL is how long a pre-auth (2FA pending) token lives before it expires.
	PreAuthTTL time.Duration

	// PermCacheTTL is how long resolved permission sets are cached in the fast store.
	PermCacheTTL time.Duration

	// PasswordMinLen is the minimum acceptable password length, in BYTES of the
	// UTF-8 encoding (not characters), enforced by ValidatePasswordPolicy. Zero selects DefaultPasswordMinLen; a
	// negative
	// value disables the minimum check.
	PasswordMinLen int

	// MaxTwoFAAttempts is the number of wrong second-factor codes tolerated
	// per user before the pre-auth token is deleted. Zero selects
	// DefaultMaxTwoFAAttempts. Counting needs an AttemptLimiter that also
	// implements AttemptCounter; otherwise the limiter's own threshold applies.
	MaxTwoFAAttempts int

	// StepUpAfter is the number of wrong passwords tolerated for one address
	// across client IPs before Authenticate demands a step-up challenge (see
	// Extensions.Challenge). The per-IP lockout cannot cap a distributed
	// attacker, or one holding a large IPv6 prefix, because each address
	// brings its own budget; this address-wide budget does, at the cost of
	// asking a legitimate user to solve a challenge. Zero (the default)
	// disables it, and a positive value needs a ChallengeVerifier or
	// Service.Validate fails with ErrChallengeConfig. The counter shares the
	// AttemptLimiter and its window with the per-IP lockout; a successful
	// login resets it. It applies to password logins only.
	StepUpAfter int

	// MaxSessionAge caps how long a session may keep rotating refresh tokens,
	// measured from the session's first token: the absolute lifetime. Zero means
	// unlimited. Idleness is bounded by the refresh token lifetime (the issuer's
	// RefreshTTL), because every rotation issues a token with a fresh expiry, so a
	// session unused for that long dies on its own. Sessions
	// that predate the session_started_at column are measured from their
	// latest token (nothing is backfilled).
	MaxSessionAge time.Duration

	// RefreshReuseGrace tolerates a refresh token being presented again shortly
	// after it was rotated, which is what two browser tabs refreshing at the
	// same moment do. Inside the window the second request gets ErrTokenRotated
	// and nothing is revoked; the client retries with the new token. Past it,
	// presenting a rotated token is token theft (ErrTokenReuse) and revokes
	// every session of the user, as before. Zero (the default) has no window.
	// A few seconds is enough; the window only delays the theft response for
	// that long, it never lets the replayed token mint a new pair.
	RefreshReuseGrace time.Duration

	// MaxCredentialsPerUser caps registered WebAuthn credentials per user.
	// Zero means unlimited.
	MaxCredentialsPerUser int

	// TrustedDeviceTTL is how long a remembered device skips the second factor;
	// zero selects DefaultTrustedDeviceTTL (30 days), a negative value disables
	// the feature. It needs a TrustedDeviceStore wired through WithExtensions.
	TrustedDeviceTTL time.Duration

	// ImpersonationTTL shortens the lifetime of an impersonation token below
	// the access token's. Zero (the default) keeps the issuer's access lifetime;
	// a positive value needs an issuer that implements AccessTokenTTLIssuer
	// (both auth/jwt issuers do) or Service.Validate fails with ErrUnsupported.
	// A value above the issuer's access lifetime is capped to it, so an
	// impersonation never outlives a normal session. Negative is rejected.
	ImpersonationTTL time.Duration

	// CeremonyTTL is how long a WebAuthn ceremony lives in a CeremonyStore.
	// Zero selects DefaultCeremonyTTL. Ignored without a CeremonyStore.
	CeremonyTTL time.Duration

	// BackupCodeLength is the length, in characters (hyphens excluded), of
	// newly generated backup codes. Zero selects DefaultBackupCodeLength (16
	// characters, 80 bits); other values are clamped to
	// [MinBackupCodeLength, MaxBackupCodeLength]. It only affects generation:
	// validation accepts any length, so previously issued 8-character codes
	// keep working.
	BackupCodeLength int

	// BackupCodeCount is how many single-use backup codes GenerateTOTPSetup and
	// RegenerateBackupCodes issue. Zero or negative selects
	// DefaultBackupCodeCount (10). Their length is BackupCodeLength.
	BackupCodeCount int

	// RequireCeremonyStore makes every WebAuthn Begin*/Finish* fail with
	// ErrCeremonyStoreRequired unless a CeremonyStore was wired through
	// WithExtensions (fail closed). Service.Validate reports the same
	// misconfiguration at startup. Default false keeps the caller-held mode.
	RequireCeremonyStore bool
}

// Service is the concrete implementation of Authenticator.
type Service struct {
	access       AccessTokenStore
	refresh      RefreshTokenStore
	otts         OTTStore
	backup       BackupCodeStore
	roles        RoleStore
	userRoles    UserRoleStore
	perms        PermissionStore
	permCache    PermCachePort
	preAuth      PreAuthStore
	issuer       TokenIssuer
	hasher       PasswordHasher
	lookup       UserLookup
	limiter      AttemptLimiter
	totp         TOTPPort
	credentials  CredentialStore
	accounts     AccountStore
	trusted      TrustedDeviceStore
	webauthn     WebAuthnPort
	replay       TOTPReplayGuard
	owners       AccessTokenOwnerFinder
	invalidator  PermCacheInvalidator
	counter      AttemptCounter
	window       AttemptWindowReporter
	incrementer  AttemptIncrementer
	logins       *keyLock
	challenge    ChallengeVerifier
	permEpoch    PermCacheEpoch
	warned       *warnings
	ceremonies   CeremonyStore
	box          SecretBox
	dummy        *dummyVerifier
	entryCheck   EntryChecker
	sessionScope SessionScope
	// clock overrides time.Now for ceremony expiry (tests); nil means time.Now.
	clock func() time.Time
	cfg   Config
}

// NewService constructs a Service with all required ports injected. Zero
// Config fields take their documented defaults. Optional capabilities are
// discovered by type assertion: TOTPReplayGuard on preAuth,
// AccessTokenOwnerFinder on access,
// PermCacheInvalidator and PermCacheEpoch on permCache, AttemptCounter,
// AttemptIncrementer and AttemptGate on limiter; the rest come from WithExtensions.
//
// Missing optional ports are reported lazily: a slog warning is logged once
// per Service on the first WebAuthn ceremony without a CeremonyStore and on
// the first TOTP verification without a TOTPReplayGuard. (Not at NewService,
// because both ports are normally wired afterwards with WithExtensions.)
func NewService(
	access AccessTokenStore,
	refresh RefreshTokenStore,
	otts OTTStore,
	backup BackupCodeStore,
	roles RoleStore,
	userRoles UserRoleStore,
	perms PermissionStore,
	permCache PermCachePort,
	preAuth PreAuthStore,
	issuer TokenIssuer,
	hasher PasswordHasher,
	lookup UserLookup,
	limiter AttemptLimiter,
	totp TOTPPort,
	credentials CredentialStore,
	webauthn WebAuthnPort,
	cfg Config,
) *Service {
	svc := &Service{
		access:      access,
		refresh:     refresh,
		otts:        otts,
		backup:      backup,
		roles:       roles,
		userRoles:   userRoles,
		perms:       perms,
		permCache:   permCache,
		preAuth:     preAuth,
		issuer:      issuer,
		hasher:      hasher,
		lookup:      lookup,
		limiter:     limiter,
		totp:        totp,
		credentials: credentials,
		webauthn:    webauthn,
		logins:      &keyLock{},
		dummy:       &dummyVerifier{},
		warned:      &warnings{},
		cfg:         cfg.withDefaults(),
	}
	svc.replay, _ = preAuth.(TOTPReplayGuard)
	svc.owners, _ = access.(AccessTokenOwnerFinder)
	svc.invalidator, _ = permCache.(PermCacheInvalidator)
	svc.counter, _ = limiter.(AttemptCounter)
	svc.window, _ = limiter.(AttemptWindowReporter)
	svc.incrementer, _ = limiter.(AttemptIncrementer)
	svc.permEpoch, _ = permCache.(PermCacheEpoch)
	return svc
}
