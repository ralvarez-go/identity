package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AuthResult is returned by Authenticate. When NeedsTwoFA is true, Pair is
// nil and PreAuthToken must be passed to CompleteTwoFA along with the TOTP
// or backup code. When NeedsTwoFA is false, Pair holds the issued credentials.
type AuthResult struct {
	Pair         *TokenPair
	User         *UserInfo
	PreAuthToken string
	NeedsTwoFA   bool
}

// Config holds timing and policy parameters for the auth Service.
type Config struct {
	// BackupCodePepper, when set (at least MinSecretKeyBytes bytes), makes new
	// backup codes be stored as "h2:" + hex(HMAC-SHA256(pepper, code)) instead
	// of an unsalted SHA-256, so a leaked table cannot be brute-forced offline
	// without the pepper. Validation tries the peppered form first, then the
	// legacy plain SHA-256, so existing codes keep working until regenerated.
	// Keep the pepper out of the database (environment or secret manager);
	// losing or changing it invalidates every peppered code. Zero keeps the
	// legacy hashing.
	BackupCodePepper []byte

	// CeremonySigningKey, when set (at least MinSecretKeyBytes bytes) and no
	// CeremonyStore is configured, makes Begin* sign the ceremony (kind, user,
	// state and expiry) with HMAC-SHA256 and Finish* reject missing, tampered
	// or expired state with ErrCeremonyTampered. A signed ceremony is still
	// caller-held and therefore replayable until it expires; a CeremonyStore
	// is stronger. Ignored when a CeremonyStore is configured.
	CeremonySigningKey []byte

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

	// MaxSessionAge caps how long a session may keep rotating refresh tokens,
	// measured from the session's first token. Zero means unlimited. Sessions
	// that predate the session_started_at column are measured from their
	// latest token (nothing is backfilled).
	MaxSessionAge time.Duration

	// MaxCredentialsPerUser caps registered WebAuthn credentials per user.
	// Zero means unlimited.
	MaxCredentialsPerUser int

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

	// RequireCeremonyStore makes every WebAuthn Begin*/Finish* fail with
	// ErrCeremonyStoreRequired unless a CeremonyStore was wired through
	// WithExtensions (fail closed). Service.Validate reports the same
	// misconfiguration at startup. Default false keeps the caller-held mode.
	RequireCeremonyStore bool
}

// CredentialAuthenticator exchanges credentials for either a token pair or a
// pending-2FA challenge.
type CredentialAuthenticator interface {
	// Authenticate validates email + password via UserLookup and either
	// returns a TokenPair (no 2FA) or a PreAuthToken (TOTP enabled).
	Authenticate(ctx context.Context, email, password string, device DeviceInfo) (AuthResult, error)

	// CompleteTwoFA exchanges a PreAuthToken and a TOTP code (or backup code)
	// for a real TokenPair, consuming the pre-auth token. The returned
	// AuthResult carries the issued Pair and the authenticated User.
	CompleteTwoFA(ctx context.Context, preAuthToken, code string, device DeviceInfo) (AuthResult, error)
}

// TokenLifecycle validates, refreshes, and issues access/refresh token pairs.
type TokenLifecycle interface {
	// ValidateAccess verifies the JWT signature and checks revocation.
	// Returns Claims on success; ErrTokenExpired or ErrTokenRevoked on failure.
	ValidateAccess(ctx context.Context, raw string) (Claims, error)

	// Refresh rotates a refresh token and issues a new TokenPair.
	// Returns ErrTokenReuse when the presented token is already revoked —
	// the caller must then revoke all tokens for the affected user.
	Refresh(ctx context.Context, rawRefresh string, device DeviceInfo) (TokenPair, error)

	// IssueTokenPair issues a new access+refresh pair for an already-
	// authenticated user (e.g. post email-verification, post password reset).
	IssueTokenPair(ctx context.Context, userID string, device DeviceInfo) (TokenPair, error)
}

// SessionTerminator revokes active sessions.
type SessionTerminator interface {
	// Logout revokes the caller's current access token and refresh token.
	Logout(ctx context.Context, accessTokenID, rawRefreshToken string) error

	// LogoutAll revokes every token issued for userID.
	LogoutAll(ctx context.Context, userID string) error

	// RevokeSession verifies that sessionID belongs to userID, then revokes it.
	// Returns ErrNotFound when the session is not found for that user.
	RevokeSession(ctx context.Context, userID, sessionID string) error
}

// OtherSessionTerminator revokes every session but the caller's own. It is
// deliberately not part of Authenticator, so adding it is not a breaking change
// for outside Authenticator implementations; *Service implements it and callers
// type-assert for it.
type OtherSessionTerminator interface {
	// LogoutOthers revokes every session of userID except the one identified
	// by currentRefreshToken (the caller's RAW refresh token), which stays
	// usable. All of the user's access tokens are revoked, including the
	// caller's current one — the caller keeps its session by exchanging its
	// refresh token for a fresh pair. When currentRefreshToken is empty,
	// unknown, expired, revoked, or owned by another user, nothing can be
	// kept and this behaves like LogoutAll.
	LogoutOthers(ctx context.Context, userID, currentRefreshToken string) error
}

// SessionLister lists a user's active sessions.
type SessionLister interface {
	// ListSessions returns the safe session view for all active refresh tokens
	// belonging to userID. currentRefreshToken is the caller's RAW refresh
	// token (the cookie/body value, not a hash or session ID); it is resolved
	// to a session so Session.Current can be set. An empty, unknown, or
	// foreign token simply leaves every session with Current=false.
	ListSessions(ctx context.Context, userID, currentRefreshToken string) ([]Session, error)
}

// SessionManagement groups session listing and revocation.
type SessionManagement interface {
	SessionTerminator
	SessionLister
}

// SessionAuth groups credential authentication, token lifecycle, and session
// management — the core sign-in surface.
type SessionAuth interface {
	CredentialAuthenticator
	TokenLifecycle
	SessionManagement
}

// PasswordCredentialManager hashes and verifies password credentials.
type PasswordCredentialManager interface {
	// HashPassword derives a hash from the plain-text password.
	HashPassword(plain string) (string, error)

	// VerifyPassword checks plain against a stored hash.
	// Returns ErrInvalidCredentials on mismatch.
	VerifyPassword(plain, hash string) error

	// NeedsRehash reports whether the hash should be upgraded on next login.
	NeedsRehash(hash string) bool
}

// PasswordPolicyChecker enforces the domain password policy.
type PasswordPolicyChecker interface {
	// ValidatePasswordPolicy returns a descriptive error when plain violates
	// the domain password rules (minimum length, etc.).
	ValidatePasswordPolicy(plain string) error
}

// OTTIssuer issues and consumes one-time tokens (email verification,
// password reset, email change).
type OTTIssuer interface {
	// IssueOTT generates and persists a one-time token of the given kind and
	// TTL, returning the raw token value for inclusion in an email link.
	IssueOTT(ctx context.Context, userID string, kind OTTKind, ttl time.Duration) (string, error)

	// ConsumeOTT validates a raw OTT, marks it used, and returns the owning
	// userID. Returns ErrTokenInvalid, ErrTokenUsed, or ErrTokenExpired.
	ConsumeOTT(ctx context.Context, raw string, kind OTTKind) (userID string, err error)
}

// PasswordManagement groups password credential, policy, and OTT-issuance
// operations.
type PasswordManagement interface {
	PasswordCredentialManager
	PasswordPolicyChecker
	OTTIssuer
}

// LoginThrottle rate-limits failed login attempts.
type LoginThrottle interface {
	// CheckAttempts returns ErrLockedOut when the key has exceeded its limit.
	CheckAttempts(ctx context.Context, key string) error

	// RecordFailure increments the failure counter for key.
	RecordFailure(ctx context.Context, key string) error

	// ResetAttempts clears the counter for key on successful authentication.
	ResetAttempts(ctx context.Context, key string) error
}

// PermissionResolver resolves and invalidates a user's cached permission set.
type PermissionResolver interface {
	// GetPermissionsForUser resolves the full permission-code set for a user,
	// checking PermCachePort first and falling through to the database on miss.
	GetPermissionsForUser(ctx context.Context, userID string) ([]string, error)

	// InvalidatePermCache removes the cached permissions for userID, forcing
	// the next call to GetPermissionsForUser to hit the database.
	InvalidatePermCache(ctx context.Context, userID string) error
}

// CredentialSecurity groups password management and the login-throttle /
// permission-resolution operations that guard the sign-in path.
type CredentialSecurity interface {
	PasswordManagement
	LoginThrottle
	PermissionResolver
}

// TOTPManager generates TOTP setups and validates TOTP codes.
type TOTPManager interface {
	// GenerateTOTPSetup generates a new TOTP key and raw backup codes.
	// The caller is responsible for persisting the secret (via
	// user.UserService.SetTOTPSecret) and the hashed codes (via
	// StoreBackupCodes) before the setup can be activated.
	GenerateTOTPSetup(ctx context.Context, accountName string) (TOTPSetup, error)

	// ValidateTOTPCode checks a TOTP code against the given base32 secret
	// WITHOUT consuming it. Use VerifyTOTPCode wherever a valid code is spent,
	// so a code cannot be replayed inside its time step.
	ValidateTOTPCode(secret, code string) bool

	// VerifyTOTPCode checks a TOTP code and, when valid, claims it so the same
	// code cannot be used twice. Every step that spends a code — the login
	// second factor, and enabling, disabling or regenerating TOTP — must go
	// through this rather than ValidateTOTPCode.
	VerifyTOTPCode(ctx context.Context, userID, secret, code string) (bool, error)
}

// BackupCodeManager stores, clears, and validates TOTP recovery codes.
type BackupCodeManager interface {
	// StoreBackupCodes hashes rawCodes and persists them under userID,
	// replacing any codes previously stored for that user.
	StoreBackupCodes(ctx context.Context, userID string, rawCodes []string) error

	// DeleteBackupCodes removes all backup codes for userID. It authenticates
	// nobody: a caller disabling TOTP (or regenerating codes) must enforce a
	// fresh re-auth itself before calling.
	DeleteBackupCodes(ctx context.Context, userID string) error

	// ValidateBackupCode checks and atomically consumes a backup code.
	// Returns ErrBackupCodeInvalid when absent or already used.
	ValidateBackupCode(ctx context.Context, userID, code string) error
}

// TOTPAndBackupCodes groups TOTP setup/validation with recovery-code
// management.
type TOTPAndBackupCodes interface {
	TOTPManager
	BackupCodeManager
}

// WebAuthnEnroller runs the WebAuthn credential-registration ceremony.
type WebAuthnEnroller interface {
	// BeginWebAuthnRegistration starts an enrollment ceremony for an
	// already-authenticated userID. userName/userDisplayName are shown to the
	// user by the platform authenticator UI (e.g. the account's email).
	BeginWebAuthnRegistration(
		ctx context.Context,
		userID, userName, userDisplayName string,
	) (options []byte, ceremony RegistrationCeremony, err error)

	// FinishWebAuthnRegistration verifies attestationResponse against
	// ceremony and, on success, persists the new credential.
	FinishWebAuthnRegistration(ctx context.Context, ceremony RegistrationCeremony, attestationResponse []byte) error
}

// WebAuthnCredentialManager lists and removes a user's enrolled WebAuthn
// credentials.
type WebAuthnCredentialManager interface {
	// ListWebAuthnCredentials returns every credential registered for userID.
	ListWebAuthnCredentials(ctx context.Context, userID string) ([]Credential, error)

	// DeleteWebAuthnCredential removes one of userID's registered credentials.
	DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error
}

// WebAuthnAuthenticator runs the WebAuthn login ceremony.
type WebAuthnAuthenticator interface {
	// BeginWebAuthnLogin starts a login ceremony for the account identified by
	// email. Returns ErrInvalidCredentials when no account matches, and
	// ErrCredentialNotFound when the account has no registered credentials.
	BeginWebAuthnLogin(ctx context.Context, email string) (options []byte, ceremony LoginCeremony, err error)

	// FinishWebAuthnLogin verifies assertionResponse against ceremony and, on
	// success, issues a TokenPair the same way password login does —
	// WebAuthn only replaces how the user proves identity.
	FinishWebAuthnLogin(
		ctx context.Context,
		ceremony LoginCeremony,
		assertionResponse []byte,
		device DeviceInfo,
	) (AuthResult, error)
}

// WebAuthnCeremonies groups WebAuthn enrollment, credential management, and
// login.
type WebAuthnCeremonies interface {
	WebAuthnEnroller
	WebAuthnCredentialManager
	WebAuthnAuthenticator
}

// MultiFactorAuth groups TOTP/backup-code and WebAuthn second-factor
// operations.
type MultiFactorAuth interface {
	TOTPAndBackupCodes
	WebAuthnCeremonies
}

// Authenticator is the authentication domain service. It owns token lifecycle,
// session management, MFA, credential helpers, and permission resolution.
//
// This is a full-surface facade over the auth package's driven ports —
// app.App is its one in-repo consumer and genuinely needs all of it. Callers
// that only need a slice of this surface (e.g. an HTTP middleware that only
// validates access tokens) should depend on the narrower interface above
// that covers exactly what they call, not on Authenticator itself.
type Authenticator interface {
	SessionAuth
	CredentialSecurity
	MultiFactorAuth
}

// Service is the concrete implementation of Authenticator.
type Service struct {
	access      AccessTokenStore
	refresh     RefreshTokenStore
	otts        OTTStore
	backup      BackupCodeStore
	roles       RoleStore
	userRoles   UserRoleStore
	perms       PermissionStore
	permCache   PermCachePort
	preAuth     PreAuthStore
	issuer      TokenIssuer
	hasher      PasswordHasher
	lookup      UserLookup
	limiter     AttemptLimiter
	totp        TOTPPort
	credentials CredentialStore
	webauthn    WebAuthnPort
	replay      TOTPReplayGuard
	invalidator PermCacheInvalidator
	counter     AttemptCounter
	incrementer AttemptIncrementer
	permEpoch   PermCacheEpoch
	warned      *warnings
	ceremonies  CeremonyStore
	box         SecretBox
	dummy       *dummyVerifier
	// clock overrides time.Now for ceremony expiry (tests); nil means time.Now.
	clock func() time.Time
	cfg   Config
}

// NewService constructs a Service with all required ports injected. Zero
// Config fields take their documented defaults. Optional capabilities are
// discovered by type assertion: TOTPReplayGuard on preAuth,
// PermCacheInvalidator and PermCacheEpoch on permCache, AttemptCounter and
// AttemptIncrementer on limiter; the rest come from WithExtensions.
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
		dummy:       &dummyVerifier{},
		warned:      &warnings{},
		cfg:         cfg.withDefaults(),
	}
	svc.replay, _ = preAuth.(TOTPReplayGuard)
	svc.invalidator, _ = permCache.(PermCacheInvalidator)
	svc.counter, _ = limiter.(AttemptCounter)
	svc.incrementer, _ = limiter.(AttemptIncrementer)
	svc.permEpoch, _ = permCache.(PermCacheEpoch)
	return svc
}

// Authenticate implements Authenticator.
//
// Ordering: the account's Disabled/Verified state is evaluated only after the
// password check, and the unknown-email path spends a dummy hash verification,
// so neither the returned error nor the response time reveals whether an
// email is registered or what state it is in to a caller without the password.
func (s *Service) Authenticate(ctx context.Context, email, password string, device DeviceInfo) (AuthResult, error) {
	key := loginKey(email)
	if err := s.limiter.Check(ctx, key); err != nil {
		return AuthResult{}, fmt.Errorf("auth: check attempts: %w", err)
	}

	identity, err := s.lookup.FindByEmail(ctx, email)
	if err != nil {
		_ = s.limiter.RecordFailure(ctx, key)
		if errors.Is(err, ErrNotFound) {
			s.dummyVerify(password)
			return AuthResult{}, ErrInvalidCredentials
		}
		return AuthResult{}, fmt.Errorf("auth: find by email: %w", err)
	}

	if verifyErr := s.hasher.Verify(password, identity.PasswordHash); verifyErr != nil {
		_ = s.limiter.RecordFailure(ctx, key)
		return AuthResult{}, ErrInvalidCredentials
	}

	if identity.Disabled || !identity.Verified {
		return AuthResult{}, ErrUserInactive
	}

	_ = s.limiter.Reset(ctx, key)

	if identity.TOTPEnabled {
		preAuthToken, issueErr := s.issuePreAuth(ctx, identity.ID)
		if issueErr != nil {
			return AuthResult{}, issueErr
		}
		return AuthResult{PreAuthToken: preAuthToken, NeedsTwoFA: true}, nil
	}

	pair, err := s.IssueTokenPair(ctx, identity.ID, device)
	if err != nil {
		return AuthResult{}, err
	}
	return AuthResult{Pair: &pair, User: userInfoFrom(identity)}, nil
}

// loginKey is the limiter key for password logins. It is namespaced ("login:")
// so it can never collide with another limiter user such as the per-user
// second-factor key ("2fa:<userID>"), and case-folded/trimmed so
// "Alice@x.io" and " alice@x.io " share one counter.
func loginKey(email string) string {
	return loginKeyPrefix + strings.ToLower(strings.TrimSpace(email))
}

// dummyVerify burns one password verification to equalize timing.
func (s *Service) dummyVerify(password string) {
	d := s.dummy
	if d == nil {
		d = &dummyVerifier{}
	}
	d.verify(s.hasher, password)
}

// twoFALocked reports ErrLockedOut when the user's second-factor attempts are
// exhausted, by the limiter's threshold or by MaxTwoFAAttempts when countable.
func (s *Service) twoFALocked(ctx context.Context, key string) error {
	if err := s.limiter.Check(ctx, key); err != nil {
		return fmt.Errorf("auth: check 2fa attempts: %w", err)
	}
	if s.counter == nil {
		return nil
	}
	n, err := s.counter.Attempts(ctx, key)
	if err != nil {
		return fmt.Errorf("auth: count 2fa attempts: %w", err)
	}
	if n >= s.maxTwoFAAttempts() {
		return ErrLockedOut
	}
	return nil
}

func (s *Service) maxTwoFAAttempts() int {
	if s.cfg.MaxTwoFAAttempts <= 0 {
		return DefaultMaxTwoFAAttempts
	}
	return s.cfg.MaxTwoFAAttempts
}

// beginTwoFAAttempt gates one second-factor attempt. With an
// AttemptIncrementer the attempt is counted atomically BEFORE the code is
// validated (record-first), so parallel guesses cannot exceed the limit: the
// attempt is rejected when the new count is above the maximum. It returns the
// new count (0 on the non-atomic fallback). Without one it falls back to the
// racy check / validate / record sequence.
func (s *Service) beginTwoFAAttempt(ctx context.Context, key, preAuthToken string) (int, error) {
	if s.incrementer == nil {
		return 0, s.lockedTwoFA(ctx, key, preAuthToken)
	}
	if err := s.limiter.Check(ctx, key); err != nil {
		if errors.Is(err, ErrLockedOut) {
			_ = s.preAuth.Delete(ctx, preAuthToken)
		}
		return 0, fmt.Errorf("auth: check 2fa attempts: %w", err)
	}
	n, err := s.incrementer.IncrementAttempts(ctx, key)
	if err != nil {
		return 0, fmt.Errorf("auth: count 2fa attempt: %w", err)
	}
	if n > s.maxTwoFAAttempts() {
		_ = s.preAuth.Delete(ctx, preAuthToken)
		return 0, ErrLockedOut
	}
	return n, nil
}

// lockedTwoFA is the non-atomic lock check; it destroys the token on lockout.
func (s *Service) lockedTwoFA(ctx context.Context, key, preAuthToken string) error {
	err := s.twoFALocked(ctx, key)
	if errors.Is(err, ErrLockedOut) {
		_ = s.preAuth.Delete(ctx, preAuthToken)
	}
	return err
}

// failTwoFA handles a wrong code and destroys the pre-auth token once the
// user's attempts are exhausted. attempt is beginTwoFAAttempt's count; when it
// is positive the failure is already recorded.
func (s *Service) failTwoFA(ctx context.Context, key, preAuthToken string, attempt int) {
	if attempt > 0 {
		if attempt >= s.maxTwoFAAttempts() || errors.Is(s.limiter.Check(ctx, key), ErrLockedOut) {
			_ = s.preAuth.Delete(ctx, preAuthToken)
		}
		return
	}
	_ = s.limiter.RecordFailure(ctx, key)
	if errors.Is(s.twoFALocked(ctx, key), ErrLockedOut) {
		_ = s.preAuth.Delete(ctx, preAuthToken)
	}
}

// CompleteTwoFA implements Authenticator.
//
// Wrong codes are limited per user (limiter key "2fa:<userID>", see
// Config.MaxTwoFAAttempts); when the limit is hit the pre-auth token is
// deleted. With an AttemptIncrementer on the limiter every attempt is counted
// atomically before the code is validated, so concurrent guesses cannot exceed
// the limit. With a TOTPReplayGuard a TOTP code is accepted once. The account
// is re-checked after the pre-auth token resolves: a user disabled or
// unverified in the meantime gets ErrUserInactive.
func (s *Service) CompleteTwoFA(ctx context.Context, preAuthToken, code string, device DeviceInfo) (AuthResult, error) {
	userID, ok, err := s.preAuth.Get(ctx, preAuthToken)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: get pre-auth: %w", err)
	}
	if !ok {
		return AuthResult{}, ErrTokenInvalid
	}

	limitKey := twoFAKeyPrefix + userID
	attempt, lockErr := s.beginTwoFAAttempt(ctx, limitKey, preAuthToken)
	if lockErr != nil {
		return AuthResult{}, lockErr
	}

	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: find by id: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return AuthResult{}, ErrUserInactive
	}

	validTOTP := false
	if identity.TOTPEnabled {
		validTOTP, err = s.VerifyTOTPCode(ctx, userID, identity.TOTPSecret, code)
		if err != nil {
			return AuthResult{}, err
		}
	}
	if !validTOTP {
		if err = s.ValidateBackupCode(ctx, userID, code); err != nil {
			if errors.Is(err, ErrBackupCodeInvalid) {
				s.failTwoFA(ctx, limitKey, preAuthToken, attempt)
				return AuthResult{}, ErrTOTPInvalid
			}
			return AuthResult{}, err
		}
	}

	if err = s.preAuth.Delete(ctx, preAuthToken); err != nil {
		return AuthResult{}, fmt.Errorf("auth: consume pre-auth: %w", err)
	}
	_ = s.limiter.Reset(ctx, limitKey)

	pair, err := s.IssueTokenPair(ctx, userID, device)
	if err != nil {
		return AuthResult{}, err
	}
	return AuthResult{Pair: &pair, User: userInfoFrom(identity)}, nil
}

// userInfoFrom projects auth's internal UserIdentity to the client-safe
// UserInfo returned in an AuthResult.
func userInfoFrom(u UserIdentity) *UserInfo {
	return &UserInfo{ID: u.ID, Email: u.Email, Name: u.Name}
}

// ValidateAccess implements Authenticator.
func (s *Service) ValidateAccess(ctx context.Context, raw string) (Claims, error) {
	claims, err := s.issuer.ValidateAccess(ctx, raw)
	if err != nil {
		return Claims{}, fmt.Errorf("auth: validate access: %w", err)
	}

	active, err := s.access.IsAccessTokenActive(ctx, claims.TokenID)
	if err != nil {
		return Claims{}, fmt.Errorf("auth: check revocation: %w", err)
	}
	if !active {
		return Claims{}, ErrTokenRevoked
	}

	return claims, nil
}

// Refresh implements Authenticator.
//
// A revoked token presented here is treated as theft (ErrTokenReuse, every
// session of the user revoked) only when it was already rotated into a child.
// A token revoked explicitly (Logout, RevokeSession, LogoutOthers) returns
// ErrTokenRevoked and leaves the user's other sessions alone. The account is
// re-checked, so disabled or unverified users get ErrUserInactive.
func (s *Service) Refresh(ctx context.Context, rawRefresh string, device DeviceInfo) (TokenPair, error) {
	oldHash := HashToken(rawRefresh)

	old, err := s.refresh.FindRefreshTokenByHash(ctx, oldHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TokenPair{}, ErrTokenInvalid
		}
		return TokenPair{}, fmt.Errorf("auth: find refresh token: %w", err)
	}
	if old.RevokedAt != nil {
		return TokenPair{}, s.revokedRefreshErr(ctx, old)
	}
	if time.Now().After(old.ExpiresAt) {
		return TokenPair{}, ErrTokenExpired
	}
	started := old.SessionStartedAt
	if started.IsZero() {
		started = old.CreatedAt
	}
	if s.cfg.MaxSessionAge > 0 && !started.IsZero() && time.Since(started) > s.cfg.MaxSessionAge {
		_ = s.refresh.RevokeRefreshToken(ctx, old.ID)
		return TokenPair{}, ErrTokenExpired
	}

	identity, err := s.lookup.FindByID(ctx, old.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TokenPair{}, ErrTokenInvalid
		}
		return TokenPair{}, fmt.Errorf("auth: find by id: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return TokenPair{}, ErrUserInactive
	}

	newAccess, err := s.issuer.IssueAccess(ctx, old.UserID, Claims{Subject: old.UserID, UserID: old.UserID})
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue access: %w", err)
	}

	newRT, err := s.issuer.IssueRefresh(ctx, old.UserID, device)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue refresh: %w", err)
	}
	newRT.RotatedFromID = &old.ID
	newRT.SessionStartedAt = started

	if err := s.refresh.RotateRefreshToken(ctx, oldHash, newRT); err != nil {
		if errors.Is(err, ErrTokenReuse) {
			// Lost a race: re-read to tell a concurrent rotation (theft
			// signal) from a concurrent explicit revoke.
			cur, findErr := s.refresh.FindRefreshTokenByHash(ctx, oldHash)
			if findErr == nil && !cur.Rotated {
				return TokenPair{}, ErrTokenRevoked
			}
			s.revokeFamily(ctx, old.UserID)
		}
		return TokenPair{}, fmt.Errorf("auth: rotate token: %w", err)
	}

	if err := s.access.SaveAccessToken(ctx, newAccess); err != nil {
		return TokenPair{}, fmt.Errorf("auth: save access token: %w", err)
	}

	return TokenPair{Access: newAccess.Raw, Refresh: newRT.Raw}, nil
}

// revokedRefreshErr classifies a presented revoked refresh token.
func (s *Service) revokedRefreshErr(ctx context.Context, old RefreshToken) error {
	if !old.Rotated {
		return ErrTokenRevoked
	}
	s.revokeFamily(ctx, old.UserID)
	return fmt.Errorf("auth: rotate token: %w", ErrTokenReuse)
}

// revokeFamily is the token-theft response: drop every session of the user.
func (s *Service) revokeFamily(ctx context.Context, userID string) {
	_ = s.refresh.RevokeAllRefreshTokens(ctx, userID)
	_ = s.access.RevokeAllAccessTokens(ctx, userID)
}

// IssueTokenPair implements Authenticator.
func (s *Service) IssueTokenPair(ctx context.Context, userID string, device DeviceInfo) (TokenPair, error) {
	access, err := s.issuer.IssueAccess(ctx, userID, Claims{Subject: userID, UserID: userID})
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue access: %w", err)
	}
	if saveAccessErr := s.access.SaveAccessToken(ctx, access); saveAccessErr != nil {
		return TokenPair{}, fmt.Errorf("auth: save access token: %w", saveAccessErr)
	}

	rt, refreshErr := s.issuer.IssueRefresh(ctx, userID, device)
	if refreshErr != nil {
		return TokenPair{}, fmt.Errorf("auth: issue refresh: %w", refreshErr)
	}
	if saveRefreshErr := s.refresh.SaveRefreshToken(ctx, rt); saveRefreshErr != nil {
		return TokenPair{}, fmt.Errorf("auth: save refresh token: %w", saveRefreshErr)
	}

	return TokenPair{Access: access.Raw, Refresh: rt.Raw}, nil
}

// Logout implements Authenticator. It revokes accessTokenID and the refresh
// token presented. Caveat: a refresh token that was already ROTATED has been
// replaced by a child, and revoking the stale one does not revoke the access
// tokens issued from the rotation; those stay valid until they expire (plus
// the verifier's leeway). Use LogoutAll to cut every token of a user.
func (s *Service) Logout(ctx context.Context, accessTokenID, rawRefreshToken string) error {
	if revokeErr := s.access.RevokeAccessToken(ctx, accessTokenID); revokeErr != nil {
		return fmt.Errorf("auth: revoke access token: %w", revokeErr)
	}
	refreshHash := HashToken(rawRefreshToken)
	rt, findErr := s.refresh.FindRefreshTokenByHash(ctx, refreshHash)
	if findErr != nil {
		if errors.Is(findErr, ErrNotFound) {
			return nil // already gone — that's fine
		}
		return fmt.Errorf("auth: find refresh token: %w", findErr)
	}
	if err := s.refresh.RevokeRefreshToken(ctx, rt.ID); err != nil {
		return fmt.Errorf("auth: revoke refresh token: %w", err)
	}
	return nil
}

// LogoutAll implements Authenticator.
func (s *Service) LogoutAll(ctx context.Context, userID string) error {
	if revokeAccessErr := s.access.RevokeAllAccessTokens(ctx, userID); revokeAccessErr != nil {
		return fmt.Errorf("auth: revoke all access tokens: %w", revokeAccessErr)
	}
	if revokeRefreshErr := s.refresh.RevokeAllRefreshTokens(ctx, userID); revokeRefreshErr != nil {
		return fmt.Errorf("auth: revoke all refresh tokens: %w", revokeRefreshErr)
	}
	return nil
}

// LogoutOthers implements Authenticator. It is NOT atomic: access tokens are
// revoked, then the session list is read and each other session revoked one by
// one. A concurrent Refresh of another session can rotate its token between
// the listing and the revoke and leave a live child. Callers needing a hard
// cut should use LogoutAll and re-issue.
func (s *Service) LogoutOthers(ctx context.Context, userID, currentRefreshToken string) error {
	keepID, err := s.currentSessionID(ctx, userID, currentRefreshToken)
	if err != nil {
		return err
	}
	if keepID == "" {
		return s.LogoutAll(ctx, userID)
	}

	if revokeAccessErr := s.access.RevokeAllAccessTokens(ctx, userID); revokeAccessErr != nil {
		return fmt.Errorf("auth: revoke all access tokens: %w", revokeAccessErr)
	}
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("auth: list sessions for logout others: %w", err)
	}
	for _, sess := range sessions {
		if sess.ID == keepID {
			continue
		}
		if err := s.refresh.RevokeRefreshToken(ctx, sess.ID); err != nil {
			return fmt.Errorf("auth: revoke session: %w", err)
		}
	}
	return nil
}

// ListSessions implements Authenticator.
func (s *Service) ListSessions(ctx context.Context, userID, currentRefreshToken string) ([]Session, error) {
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list sessions: %w", err)
	}
	currentID, err := s.currentSessionID(ctx, userID, currentRefreshToken)
	if err != nil {
		return nil, err
	}
	if currentID == "" {
		return sessions, nil
	}
	for i, sess := range sessions {
		if sess.ID == currentID {
			sessions[i].Current = true
		}
	}
	return sessions, nil
}

// currentSessionID resolves the caller's raw refresh token to its session ID
// (the refresh_tokens row ID). It returns "" — not an error — when there is no
// usable current session: the token is empty, unknown, revoked, expired, or
// belongs to another user.
func (s *Service) currentSessionID(ctx context.Context, userID, rawRefresh string) (string, error) {
	if rawRefresh == "" {
		return "", nil
	}
	rt, err := s.refresh.FindRefreshTokenByHash(ctx, HashToken(rawRefresh))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", nil
		}
		return "", fmt.Errorf("auth: find current refresh token: %w", err)
	}
	if rt.UserID != userID || rt.RevokedAt != nil || time.Now().After(rt.ExpiresAt) {
		return "", nil
	}
	return rt.ID, nil
}

// RevokeSession implements Authenticator. It revokes the session's refresh
// token only: access tokens already issued for that session are not revoked
// (they are not linked to a session) and stay valid until they expire, plus
// the verifier's leeway. Keep access-token TTLs short, or use LogoutAll.
func (s *Service) RevokeSession(ctx context.Context, userID, sessionID string) error {
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("auth: list sessions for revoke: %w", err)
	}
	for _, sess := range sessions {
		if sess.ID == sessionID {
			if err := s.refresh.RevokeRefreshToken(ctx, sessionID); err != nil {
				return fmt.Errorf("auth: revoke session: %w", err)
			}
			return nil
		}
	}
	return ErrNotFound
}

// HashPassword implements Authenticator.
func (s *Service) HashPassword(plain string) (string, error) {
	if len(plain) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	h, err := s.hasher.Hash(plain)
	if err != nil {
		return "", fmt.Errorf("auth: hash password: %w", err)
	}
	return h, nil
}

// VerifyPassword implements Authenticator.
func (s *Service) VerifyPassword(plain, hash string) error {
	if err := s.hasher.Verify(plain, hash); err != nil {
		return fmt.Errorf("auth: verify password: %w", err)
	}
	return nil
}

// NeedsRehash implements Authenticator.
func (s *Service) NeedsRehash(hash string) bool {
	return s.hasher.NeedsRehash(hash)
}

// ValidatePasswordPolicy implements Authenticator. Lengths are measured in
// BYTES of the UTF-8 encoding, not characters, for both the minimum
// (Config.PasswordMinLen) and MaxPasswordBytes.
func (s *Service) ValidatePasswordPolicy(plain string) error {
	if len(plain) < s.cfg.PasswordMinLen {
		return ErrPasswordTooShort(s.cfg.PasswordMinLen)
	}
	if len(plain) > MaxPasswordBytes {
		return ErrPasswordTooLong
	}
	return nil
}

// IssueOTT implements Authenticator.
func (s *Service) IssueOTT(ctx context.Context, userID string, kind OTTKind, ttl time.Duration) (string, error) {
	raw := generateToken(TokenLength)
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("auth: generate OTT id: %w", err)
	}
	t := OneTimeToken{
		ID:        id.String(),
		UserID:    userID,
		Kind:      kind,
		Raw:       raw,
		Hash:      HashToken(raw),
		ExpiresAt: time.Now().Add(ttl),
	}
	if err := s.otts.SaveOTT(ctx, t); err != nil {
		return "", fmt.Errorf("auth: save OTT: %w", err)
	}
	return raw, nil
}

// RevokeOTTs marks every unused one-time token of userID and kind as used, so
// an outstanding link (for example a password-reset email) stops working.
// Returns ErrUnsupported when the OTTStore does not implement OTTRevoker.
func (s *Service) RevokeOTTs(ctx context.Context, userID string, kind OTTKind) error {
	revoker, ok := s.otts.(OTTRevoker)
	if !ok {
		return ErrUnsupported
	}
	if err := revoker.RevokeOTTsByUser(ctx, userID, kind); err != nil {
		return fmt.Errorf("auth: revoke OTTs: %w", err)
	}
	return nil
}

// ConsumeOTT implements Authenticator.
func (s *Service) ConsumeOTT(ctx context.Context, raw string, kind OTTKind) (string, error) {
	t, err := s.otts.FindOTTByHash(ctx, HashToken(raw), kind)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", ErrTokenInvalid
		}
		return "", fmt.Errorf("auth: find OTT: %w", err)
	}
	if t.UsedAt != nil {
		return "", ErrTokenUsed
	}
	if time.Now().After(t.ExpiresAt) {
		return "", ErrTokenExpired
	}
	if err := s.otts.MarkOTTUsed(ctx, t.ID); err != nil {
		if errors.Is(err, ErrTokenUsed) {
			return "", ErrTokenUsed // lost a race with a concurrent consumer
		}
		return "", fmt.Errorf("auth: mark OTT used: %w", err)
	}
	return t.UserID, nil
}

// StoreBackupCodes implements Authenticator. Codes are hashed in their
// normalized form (see normalizeBackupCode): with Config.BackupCodePepper as
// "h2:" + HMAC-SHA256, otherwise as a plain SHA-256 (legacy).
func (s *Service) StoreBackupCodes(ctx context.Context, userID string, rawCodes []string) error {
	if err := s.checkBackupPepper(); err != nil {
		return err
	}
	hashes := make([]string, len(rawCodes))
	for i, code := range rawCodes {
		hashes[i] = s.hashBackupCode(normalizeBackupCode(code))
	}
	if err := s.backup.SaveBackupCodes(ctx, userID, hashes); err != nil {
		return fmt.Errorf("auth: save backup codes: %w", err)
	}
	return nil
}

// normalizeBackupCode upper-cases code and strips hyphens and spaces so
// "abcd-efgh" matches "ABCDEFGH".
func normalizeBackupCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// RegenerateBackupCodes implements BackupCodeRegenerator. It performs NO
// authentication of the caller: the CALLER must enforce a fresh re-auth
// (password or TOTP via VerifyTOTPCode) before invoking it, because the new
// codes invalidate the old set and grant second-factor bypass.
func (s *Service) RegenerateBackupCodes(ctx context.Context, userID string) ([]string, error) {
	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: find by id: %w", err)
	}
	if !identity.TOTPEnabled {
		return nil, ErrTOTPNotEnabled
	}
	codes, err := generateBackupCodes(DefaultBackupCodeCount, s.cfg.BackupCodeLength)
	if err != nil {
		return nil, fmt.Errorf("auth: generate backup codes: %w", err)
	}
	if storeErr := s.StoreBackupCodes(ctx, userID, codes); storeErr != nil {
		return nil, storeErr
	}
	return codes, nil
}

// DeleteBackupCodes implements Authenticator.
func (s *Service) DeleteBackupCodes(ctx context.Context, userID string) error {
	if err := s.backup.DeleteAllBackupCodes(ctx, userID); err != nil {
		return fmt.Errorf("auth: delete backup codes: %w", err)
	}
	return nil
}

// ValidateBackupCode implements Authenticator.
//
// The code is normalized (case, hyphens, spaces) before hashing; the raw form
// is tried as well so hashes stored before normalization stay valid.
func (s *Service) ValidateBackupCode(ctx context.Context, userID, code string) error {
	bc, err := s.findBackupCode(ctx, userID, code)
	if err != nil {
		return err
	}
	if bc.UsedAt != nil {
		return ErrBackupCodeInvalid
	}
	if err := s.backup.MarkBackupCodeUsed(ctx, bc.ID); err != nil {
		if errors.Is(err, ErrBackupCodeInvalid) {
			return ErrBackupCodeInvalid // lost a race with a concurrent attempt
		}
		return fmt.Errorf("auth: mark backup code used: %w", err)
	}
	return nil
}

// findBackupCode looks up code by its peppered hash (when a pepper is
// configured), then its normalized plain hash, then its literal one.
func (s *Service) findBackupCode(ctx context.Context, userID, code string) (BackupCode, error) {
	if err := s.checkBackupPepper(); err != nil {
		return BackupCode{}, err
	}
	if len(s.cfg.BackupCodePepper) > 0 {
		bc, err := s.backup.FindBackupCodeByHash(ctx, userID, s.hashBackupCode(normalizeBackupCode(code)))
		if err == nil {
			return bc, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return BackupCode{}, fmt.Errorf("auth: find backup code: %w", err)
		}
	}
	forms := []string{normalizeBackupCode(code)}
	if forms[0] != code {
		forms = append(forms, code)
	}
	for _, form := range forms {
		bc, err := s.backup.FindBackupCodeByHash(ctx, userID, HashToken(form))
		if err == nil {
			return bc, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return BackupCode{}, fmt.Errorf("auth: find backup code: %w", err)
		}
	}
	return BackupCode{}, ErrBackupCodeInvalid
}

// CheckAttempts implements Authenticator. The throttle methods operate on the
// LOGIN namespace: key is the email, trimmed and lower-cased, and stored as
// "login:<email>" (the same counter Authenticate uses). They cannot reach the
// "2fa:" keys. Signatures are unchanged from earlier versions, but counters
// written by them before v1.9 under the raw key are no longer consulted.
func (s *Service) CheckAttempts(ctx context.Context, key string) error {
	if err := s.limiter.Check(ctx, loginKey(key)); err != nil {
		return fmt.Errorf("auth: check attempts: %w", err)
	}
	return nil
}

// RecordFailure implements Authenticator.
func (s *Service) RecordFailure(ctx context.Context, key string) error {
	if err := s.limiter.RecordFailure(ctx, loginKey(key)); err != nil {
		return fmt.Errorf("auth: record failure: %w", err)
	}
	return nil
}

// ResetAttempts implements Authenticator.
func (s *Service) ResetAttempts(ctx context.Context, key string) error {
	if err := s.limiter.Reset(ctx, loginKey(key)); err != nil {
		return fmt.Errorf("auth: reset attempts: %w", err)
	}
	return nil
}

// GetPermissionsForUser implements Authenticator.
//
// With a PermCacheEpoch cache the epoch is captured before the database read
// and the result stored with SetIfEpoch, so a permission set read before an
// Invalidate/InvalidateAll is never cached after it.
func (s *Service) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	if s.permEpoch != nil {
		return s.permissionsWithEpoch(ctx, userID)
	}
	cached, ok, err := s.permCache.Get(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: perm cache get: %w", err)
	}
	if ok {
		return cached, nil
	}

	perms, err := s.perms.GetPermissionsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: get permissions: %w", err)
	}

	_ = s.permCache.Set(ctx, userID, perms, s.cfg.PermCacheTTL)
	return perms, nil
}

// permissionsWithEpoch is GetPermissionsForUser over a PermCacheEpoch.
func (s *Service) permissionsWithEpoch(ctx context.Context, userID string) ([]string, error) {
	cached, ok, epoch, err := s.permEpoch.GetWithEpoch(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: perm cache get: %w", err)
	}
	if ok {
		return cached, nil
	}
	perms, err := s.perms.GetPermissionsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: get permissions: %w", err)
	}
	_, _ = s.permEpoch.SetIfEpoch(ctx, userID, perms, s.cfg.PermCacheTTL, epoch)
	return perms, nil
}

// InvalidatePermCache implements Authenticator.
func (s *Service) InvalidatePermCache(ctx context.Context, userID string) error {
	if err := s.permCache.Invalidate(ctx, userID); err != nil {
		return fmt.Errorf("auth: invalidate perm cache: %w", err)
	}
	return nil
}

// InvalidateAllPermCache implements PermCacheAllInvalidator. It returns
// ErrUnsupported when the PermCachePort cannot drop everything (does not
// implement PermCacheInvalidator). Best-effort: see PermCacheAllInvalidator.
func (s *Service) InvalidateAllPermCache(ctx context.Context) error {
	if s.invalidator == nil {
		return ErrUnsupported
	}
	if err := s.invalidator.InvalidateAll(ctx); err != nil {
		return fmt.Errorf("auth: invalidate all perm cache: %w", err)
	}
	return nil
}

// GenerateTOTPSetup implements Authenticator.
func (s *Service) GenerateTOTPSetup(_ context.Context, accountName string) (TOTPSetup, error) {
	secret, qrURL, err := s.totp.GenerateKey(TOTPIssuer, accountName)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("auth: generate TOTP key: %w", err)
	}
	codes, err := generateBackupCodes(DefaultBackupCodeCount, s.cfg.BackupCodeLength)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("auth: generate backup codes: %w", err)
	}
	sealed, err := s.SealTOTPSecret(secret)
	if err != nil {
		return TOTPSetup{}, err
	}
	return TOTPSetup{Secret: secret, SealedSecret: sealed, QRURL: qrURL, BackupCodes: codes}, nil
}

// SealTOTPSecret implements TOTPSecretSealer. Without a SecretBox it returns
// secret unchanged.
func (s *Service) SealTOTPSecret(secret string) (string, error) {
	if s.box == nil {
		return secret, nil
	}
	sealed, err := s.box.Seal(secret)
	if err != nil {
		return "", fmt.Errorf("auth: seal TOTP secret: %w", err)
	}
	return sealedSecretPrefix + sealed, nil
}

// openTOTPSecret reverses SealTOTPSecret; unprefixed secrets are plaintext.
func (s *Service) openTOTPSecret(stored string) (string, error) {
	rest, sealed := strings.CutPrefix(stored, sealedSecretPrefix)
	if !sealed {
		return stored, nil
	}
	if s.box == nil {
		return "", errors.New("auth: TOTP secret is sealed but no SecretBox is configured")
	}
	plain, err := s.box.Open(rest)
	if err != nil {
		return "", fmt.Errorf("auth: open TOTP secret: %w", err)
	}
	return plain, nil
}

// ValidateTOTPCode implements Authenticator. It does not apply replay
// protection (no user is known); use VerifyTOTPCode for that. An undecryptable
// sealed secret validates as false.
func (s *Service) ValidateTOTPCode(secret, code string) bool {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return false
	}
	plain, err := s.openTOTPSecret(secret)
	if err != nil {
		return false
	}
	return s.totp.ValidateCode(plain, code)
}

// normalizeTOTPCode trims surrounding whitespace and requires exactly
// TOTPCodeDigits ASCII digits. Validation and the replay claim both use the
// normalized form, so " 123456" and "123456\n" cannot bypass replay protection
// by differing from the claimed string.
func normalizeTOTPCode(code string) (string, bool) {
	code = strings.TrimSpace(code)
	if len(code) != TOTPCodeDigits {
		return "", false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return code, true
}

// VerifyTOTPCode implements TOTPVerifier.
//
// The code is normalized (see normalizeTOTPCode) before validation and before
// the replay claim; anything but six digits is invalid. Every TOTP check that
// consumes a code (login second factor, enable, disable, regenerate) must go
// through this method so a code is single-use.
func (s *Service) VerifyTOTPCode(ctx context.Context, userID, secret, code string) (bool, error) {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return false, nil
	}
	plain, err := s.openTOTPSecret(secret)
	if err != nil {
		return false, err
	}
	if !s.totp.ValidateCode(plain, code) {
		return false, nil
	}
	if s.replay == nil {
		s.warnTOTPWithoutReplayGuard()
		return true, nil
	}
	claimed, err := s.replay.ClaimTOTPCode(ctx, userID, code)
	if err != nil {
		return false, fmt.Errorf("auth: claim TOTP code: %w", err)
	}
	return claimed, nil
}

// BeginWebAuthnRegistration implements Authenticator. With Config
// .MaxCredentialsPerUser set, ErrTooManyCredentials is returned when the user
// is at the cap; with a CeremonyStore the returned ceremony carries an ID.
func (s *Service) BeginWebAuthnRegistration(
	ctx context.Context,
	userID, userName, userDisplayName string,
) ([]byte, RegistrationCeremony, error) {
	if err := s.checkCeremonyConfig(); err != nil {
		return nil, RegistrationCeremony{}, err
	}
	s.warnWebAuthnWithoutCeremonies()
	existing, err := s.credentials.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, RegistrationCeremony{}, fmt.Errorf("auth: list credentials for registration: %w", err)
	}
	if s.atCredentialCap(len(existing)) {
		return nil, RegistrationCeremony{}, ErrTooManyCredentials
	}
	options, ceremony, err := s.webauthn.BeginRegistration(userID, userName, userDisplayName, existing)
	if err != nil {
		return nil, RegistrationCeremony{}, fmt.Errorf("auth: begin webauthn registration: %w", err)
	}
	if s.ceremonies != nil {
		ceremony.ID = ceremonyIDPrefixRegister + generateToken(TokenLength)
		if err = s.ceremonies.SaveCeremony(
			ctx,
			ceremony.ID,
			ceremony.UserID,
			ceremony.State,
			s.cfg.CeremonyTTL,
		); err != nil {
			return nil, RegistrationCeremony{}, fmt.Errorf("auth: save webauthn ceremony: %w", err)
		}
	} else if s.ceremonySigningActive() {
		ceremony.ExpiresAt = s.ceremonyExpiry()
		ceremony.Signature = s.signCeremony(ceremonyKindRegister, ceremony.UserID, ceremony.State, ceremony.ExpiresAt)
	}
	return options, ceremony, nil
}

func (s *Service) atCredentialCap(n int) bool {
	return s.cfg.MaxCredentialsPerUser > 0 && n >= s.cfg.MaxCredentialsPerUser
}

// takeCeremony consumes a stored ceremony by id, enforcing single use and the
// expected kind prefix. Missing/expired/consumed maps to
// ErrWebAuthnVerificationFailed.
func (s *Service) takeCeremony(ctx context.Context, id, prefix string) (userID string, state []byte, err error) {
	if !strings.HasPrefix(id, prefix) {
		return "", nil, fmt.Errorf("%w: unknown ceremony", ErrWebAuthnVerificationFailed)
	}
	userID, state, ok, err := s.ceremonies.TakeCeremony(ctx, id)
	if err != nil {
		return "", nil, fmt.Errorf("auth: take webauthn ceremony: %w", err)
	}
	if !ok {
		return "", nil, fmt.Errorf("%w: ceremony expired or already used", ErrWebAuthnVerificationFailed)
	}
	return userID, state, nil
}

// FinishWebAuthnRegistration implements Authenticator. With a CeremonyStore
// the ceremony (state and user) is taken from the store and is single-use.
//
// Deprecated: use FinishWebAuthnRegistrationFor, which also checks that the
// ceremony belongs to the authenticated user. This method trusts the ceremony
// alone, so with a leaked ceremony ID a registration can be completed into
// another account's credential list.
func (s *Service) FinishWebAuthnRegistration(
	ctx context.Context,
	ceremony RegistrationCeremony,
	attestationResponse []byte,
) error {
	return s.finishWebAuthnRegistration(ctx, "", false, ceremony, attestationResponse)
}

// FinishWebAuthnRegistrationFor is FinishWebAuthnRegistration that additionally
// requires the ceremony to belong to userID, the authenticated user making the
// request (never a value taken from the request body). A different user, or an
// empty userID, yields ErrCeremonyUserMismatch (joined with
// ErrWebAuthnVerificationFailed); the ceremony is consumed either way.
func (s *Service) FinishWebAuthnRegistrationFor(
	ctx context.Context,
	userID string,
	ceremony RegistrationCeremony,
	attestationResponse []byte,
) error {
	return s.finishWebAuthnRegistration(ctx, userID, true, ceremony, attestationResponse)
}

func (s *Service) finishWebAuthnRegistration(
	ctx context.Context,
	expectedUserID string,
	bind bool,
	ceremony RegistrationCeremony,
	attestationResponse []byte,
) error {
	if err := s.checkCeremonyConfig(); err != nil {
		return err
	}
	if s.ceremonies != nil {
		userID, state, err := s.takeCeremony(ctx, ceremony.ID, ceremonyIDPrefixRegister)
		if err != nil {
			return err
		}
		ceremony.UserID, ceremony.State = userID, state
	} else if s.ceremonySigningActive() {
		if err := s.verifyCeremony(
			ceremonyKindRegister, ceremony.UserID, ceremony.State, ceremony.ExpiresAt, ceremony.Signature,
		); err != nil {
			return err
		}
	}
	if bind && (expectedUserID == "" || ceremony.UserID != expectedUserID) {
		return errCeremonyUserMismatch()
	}
	if s.cfg.MaxCredentialsPerUser > 0 {
		existing, err := s.credentials.FindCredentialsByUserID(ctx, ceremony.UserID)
		if err != nil {
			return fmt.Errorf("auth: list credentials for registration: %w", err)
		}
		if s.atCredentialCap(len(existing)) {
			return ErrTooManyCredentials
		}
	}
	cred, err := s.webauthn.FinishRegistration(ceremony, attestationResponse)
	if err != nil {
		return fmt.Errorf("auth: finish webauthn registration: %w", err)
	}
	cred.UserID = ceremony.UserID
	if err := s.credentials.SaveCredential(ctx, cred); err != nil {
		return fmt.Errorf("auth: save webauthn credential: %w", err)
	}
	return nil
}

// ListWebAuthnCredentials implements Authenticator.
func (s *Service) ListWebAuthnCredentials(ctx context.Context, userID string) ([]Credential, error) {
	creds, err := s.credentials.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list webauthn credentials: %w", err)
	}
	return creds, nil
}

// DeleteWebAuthnCredential implements Authenticator.
func (s *Service) DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error {
	if err := s.credentials.DeleteCredential(ctx, userID, credentialID); err != nil {
		return fmt.Errorf("auth: delete webauthn credential: %w", err)
	}
	return nil
}

// BeginWebAuthnLogin implements Authenticator. To avoid account enumeration an
// unknown, disabled/unverified, or credential-less account all yield
// ErrInvalidCredentials.
func (s *Service) BeginWebAuthnLogin(ctx context.Context, email string) ([]byte, LoginCeremony, error) {
	if err := s.checkCeremonyConfig(); err != nil {
		return nil, LoginCeremony{}, err
	}
	s.warnWebAuthnWithoutCeremonies()
	identity, err := s.lookup.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, LoginCeremony{}, ErrInvalidCredentials
		}
		return nil, LoginCeremony{}, fmt.Errorf("auth: begin webauthn login: find email: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return nil, LoginCeremony{}, ErrInvalidCredentials
	}

	credentials, err := s.credentials.FindCredentialsByUserID(ctx, identity.ID)
	if err != nil {
		return nil, LoginCeremony{}, fmt.Errorf("auth: list credentials for login: %w", err)
	}
	if len(credentials) == 0 {
		return nil, LoginCeremony{}, ErrInvalidCredentials
	}

	options, ceremony, err := s.webauthn.BeginLogin(identity.ID, credentials)
	if err != nil {
		return nil, LoginCeremony{}, fmt.Errorf("auth: begin webauthn login: %w", err)
	}
	if s.ceremonies != nil {
		ceremony.ID = ceremonyIDPrefixLogin + generateToken(TokenLength)
		if err = s.ceremonies.SaveCeremony(
			ctx,
			ceremony.ID,
			ceremony.UserID,
			ceremony.State,
			s.cfg.CeremonyTTL,
		); err != nil {
			return nil, LoginCeremony{}, fmt.Errorf("auth: save webauthn ceremony: %w", err)
		}
	} else if s.ceremonySigningActive() {
		ceremony.ExpiresAt = s.ceremonyExpiry()
		ceremony.Signature = s.signCeremony(ceremonyKindLogin, ceremony.UserID, ceremony.State, ceremony.ExpiresAt)
	}
	return options, ceremony, nil
}

// FinishWebAuthnLogin implements Authenticator. The account is re-checked and
// ErrUserInactive returned when disabled or unverified. With a CeremonyStore
// the ceremony is taken from the store and is single-use.
//
// Deprecated: use FinishWebAuthnLoginFor, which can additionally check that
// the ceremony belongs to the expected user.
func (s *Service) FinishWebAuthnLogin(
	ctx context.Context,
	ceremony LoginCeremony,
	assertionResponse []byte,
	device DeviceInfo,
) (AuthResult, error) {
	return s.finishWebAuthnLogin(ctx, "", ceremony, assertionResponse, device)
}

// FinishWebAuthnLoginFor is FinishWebAuthnLogin that additionally requires the
// ceremony to belong to expectedUserID, rejecting a mismatch with
// ErrCeremonyUserMismatch (joined with ErrWebAuthnVerificationFailed).
//
// expectedUserID is whatever the caller already knows about who is logging in
// (for example the account resolved from the pre-auth step). It MAY be empty
// for discoverable/usernameless flows where the user is only learned from the
// ceremony; an empty value skips the comparison, exactly like
// FinishWebAuthnLogin. The ceremony is consumed either way.
func (s *Service) FinishWebAuthnLoginFor(
	ctx context.Context,
	expectedUserID string,
	ceremony LoginCeremony,
	assertionResponse []byte,
	device DeviceInfo,
) (AuthResult, error) {
	return s.finishWebAuthnLogin(ctx, expectedUserID, ceremony, assertionResponse, device)
}

func (s *Service) finishWebAuthnLogin(
	ctx context.Context,
	expectedUserID string,
	ceremony LoginCeremony,
	assertionResponse []byte,
	device DeviceInfo,
) (AuthResult, error) {
	if err := s.checkCeremonyConfig(); err != nil {
		return AuthResult{}, err
	}
	if s.ceremonies != nil {
		userID, state, err := s.takeCeremony(ctx, ceremony.ID, ceremonyIDPrefixLogin)
		if err != nil {
			return AuthResult{}, err
		}
		ceremony.UserID, ceremony.State = userID, state
	} else if s.ceremonySigningActive() {
		if err := s.verifyCeremony(
			ceremonyKindLogin, ceremony.UserID, ceremony.State, ceremony.ExpiresAt, ceremony.Signature,
		); err != nil {
			return AuthResult{}, err
		}
	}
	if expectedUserID != "" && ceremony.UserID != expectedUserID {
		return AuthResult{}, errCeremonyUserMismatch()
	}

	identity, err := s.lookup.FindByID(ctx, ceremony.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AuthResult{}, ErrWebAuthnVerificationFailed
		}
		return AuthResult{}, fmt.Errorf("auth: finish webauthn login: find user: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return AuthResult{}, ErrUserInactive
	}

	credentials, err := s.credentials.FindCredentialsByUserID(ctx, ceremony.UserID)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: list credentials for login: %w", err)
	}

	credentialID, newSignCount, err := s.webauthn.FinishLogin(ceremony, credentials, assertionResponse)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: finish webauthn login: %w", err)
	}
	if err = s.credentials.UpdateCredentialSignCount(ctx, credentialID, newSignCount); err != nil {
		return AuthResult{}, fmt.Errorf("auth: update credential sign count: %w", err)
	}

	pair, err := s.IssueTokenPair(ctx, ceremony.UserID, device)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: finish webauthn login: issue token pair: %w", err)
	}
	return AuthResult{Pair: &pair, User: userInfoFrom(identity)}, nil
}

func (s *Service) issuePreAuth(ctx context.Context, userID string) (string, error) {
	token := generateToken(TokenLength)
	if err := s.preAuth.Set(ctx, token, userID, s.cfg.PreAuthTTL); err != nil {
		return "", fmt.Errorf("auth: set pre-auth token: %w", err)
	}
	return token, nil
}
