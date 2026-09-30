package auth

import (
	"context"
	"errors"
	"fmt"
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
	// PreAuthTTL is how long a pre-auth (2FA pending) token lives before it expires.
	PreAuthTTL time.Duration

	// PermCacheTTL is how long resolved permission sets are cached in the fast store.
	PermCacheTTL time.Duration

	// PasswordMinLen is the minimum acceptable password length enforced by
	// ValidatePasswordPolicy. Zero disables the check.
	PasswordMinLen int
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

	// ValidateTOTPCode checks a TOTP code against the given base32 secret.
	ValidateTOTPCode(secret, code string) bool
}

// BackupCodeManager stores, clears, and validates TOTP recovery codes.
type BackupCodeManager interface {
	// StoreBackupCodes hashes rawCodes and persists them under userID,
	// replacing any codes previously stored for that user.
	StoreBackupCodes(ctx context.Context, userID string, rawCodes []string) error

	// DeleteBackupCodes removes all backup codes for userID.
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
	cfg         Config
}

// NewService constructs a Service with all required ports injected.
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
	return &Service{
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
		cfg:         cfg,
	}
}

// Authenticate implements Authenticator.
func (s *Service) Authenticate(ctx context.Context, email, password string, device DeviceInfo) (AuthResult, error) {
	if err := s.limiter.Check(ctx, email); err != nil {
		return AuthResult{}, fmt.Errorf("auth: check attempts: %w", err)
	}

	identity, err := s.lookup.FindByEmail(ctx, email)
	if err != nil {
		_ = s.limiter.RecordFailure(ctx, email)
		if errors.Is(err, ErrNotFound) {
			return AuthResult{}, ErrInvalidCredentials
		}
		return AuthResult{}, fmt.Errorf("auth: find by email: %w", err)
	}

	if identity.Disabled {
		return AuthResult{}, ErrUserInactive
	}
	if !identity.Verified {
		return AuthResult{}, ErrUserInactive
	}

	if verifyErr := s.hasher.Verify(password, identity.PasswordHash); verifyErr != nil {
		_ = s.limiter.RecordFailure(ctx, email)
		return AuthResult{}, ErrInvalidCredentials
	}

	_ = s.limiter.Reset(ctx, email)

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

// CompleteTwoFA implements Authenticator.
func (s *Service) CompleteTwoFA(ctx context.Context, preAuthToken, code string, device DeviceInfo) (AuthResult, error) {
	userID, ok, err := s.preAuth.Get(ctx, preAuthToken)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: get pre-auth: %w", err)
	}
	if !ok {
		return AuthResult{}, ErrTokenInvalid
	}

	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: find by id: %w", err)
	}

	validTOTP := identity.TOTPEnabled && s.totp.ValidateCode(identity.TOTPSecret, code)
	if !validTOTP {
		if err = s.ValidateBackupCode(ctx, userID, code); err != nil {
			return AuthResult{}, ErrTOTPInvalid
		}
	}

	if err = s.preAuth.Delete(ctx, preAuthToken); err != nil {
		return AuthResult{}, fmt.Errorf("auth: consume pre-auth: %w", err)
	}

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
func (s *Service) Refresh(ctx context.Context, rawRefresh string, device DeviceInfo) (TokenPair, error) {
	oldHash := HashToken(rawRefresh)

	old, err := s.refresh.FindRefreshTokenByHash(ctx, oldHash)
	if err != nil {
		return TokenPair{}, ErrTokenInvalid
	}
	if time.Now().After(old.ExpiresAt) {
		return TokenPair{}, ErrTokenExpired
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

	if err := s.refresh.RotateRefreshToken(ctx, oldHash, newRT); err != nil {
		if errors.Is(err, ErrTokenReuse) {
			_ = s.refresh.RevokeAllRefreshTokens(ctx, old.UserID)
			_ = s.access.RevokeAllAccessTokens(ctx, old.UserID)
		}
		return TokenPair{}, fmt.Errorf("auth: rotate token: %w", err)
	}

	if err := s.access.SaveAccessToken(ctx, newAccess); err != nil {
		return TokenPair{}, fmt.Errorf("auth: save access token: %w", err)
	}

	return TokenPair{Access: newAccess.Raw, Refresh: newRT.Raw}, nil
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

// Logout implements Authenticator.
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

// LogoutOthers implements Authenticator.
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

// RevokeSession implements Authenticator.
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

// ValidatePasswordPolicy implements Authenticator.
func (s *Service) ValidatePasswordPolicy(plain string) error {
	if len(plain) < s.cfg.PasswordMinLen {
		return ErrPasswordTooShort(s.cfg.PasswordMinLen)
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

// StoreBackupCodes implements Authenticator.
func (s *Service) StoreBackupCodes(ctx context.Context, userID string, rawCodes []string) error {
	hashes := make([]string, len(rawCodes))
	for i, code := range rawCodes {
		hashes[i] = HashToken(code)
	}
	if err := s.backup.SaveBackupCodes(ctx, userID, hashes); err != nil {
		return fmt.Errorf("auth: save backup codes: %w", err)
	}
	return nil
}

// DeleteBackupCodes implements Authenticator.
func (s *Service) DeleteBackupCodes(ctx context.Context, userID string) error {
	if err := s.backup.DeleteAllBackupCodes(ctx, userID); err != nil {
		return fmt.Errorf("auth: delete backup codes: %w", err)
	}
	return nil
}

// ValidateBackupCode implements Authenticator.
func (s *Service) ValidateBackupCode(ctx context.Context, userID, code string) error {
	bc, err := s.backup.FindBackupCodeByHash(ctx, userID, HashToken(code))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrBackupCodeInvalid
		}
		return fmt.Errorf("auth: find backup code: %w", err)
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

// CheckAttempts implements Authenticator.
func (s *Service) CheckAttempts(ctx context.Context, key string) error {
	if err := s.limiter.Check(ctx, key); err != nil {
		return fmt.Errorf("auth: check attempts: %w", err)
	}
	return nil
}

// RecordFailure implements Authenticator.
func (s *Service) RecordFailure(ctx context.Context, key string) error {
	if err := s.limiter.RecordFailure(ctx, key); err != nil {
		return fmt.Errorf("auth: record failure: %w", err)
	}
	return nil
}

// ResetAttempts implements Authenticator.
func (s *Service) ResetAttempts(ctx context.Context, key string) error {
	if err := s.limiter.Reset(ctx, key); err != nil {
		return fmt.Errorf("auth: reset attempts: %w", err)
	}
	return nil
}

// GetPermissionsForUser implements Authenticator.
func (s *Service) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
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

// InvalidatePermCache implements Authenticator.
func (s *Service) InvalidatePermCache(ctx context.Context, userID string) error {
	if err := s.permCache.Invalidate(ctx, userID); err != nil {
		return fmt.Errorf("auth: invalidate perm cache: %w", err)
	}
	return nil
}

// GenerateTOTPSetup implements Authenticator.
func (s *Service) GenerateTOTPSetup(_ context.Context, accountName string) (TOTPSetup, error) {
	secret, qrURL, err := s.totp.GenerateKey(TOTPIssuer, accountName)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("auth: generate TOTP key: %w", err)
	}
	codes, err := s.totp.GenerateBackupCodes(DefaultBackupCodeCount)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("auth: generate backup codes: %w", err)
	}
	return TOTPSetup{Secret: secret, QRURL: qrURL, BackupCodes: codes}, nil
}

// ValidateTOTPCode implements Authenticator.
func (s *Service) ValidateTOTPCode(secret, code string) bool {
	return s.totp.ValidateCode(secret, code)
}

// BeginWebAuthnRegistration implements Authenticator.
func (s *Service) BeginWebAuthnRegistration(
	ctx context.Context,
	userID, userName, userDisplayName string,
) ([]byte, RegistrationCeremony, error) {
	existing, err := s.credentials.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, RegistrationCeremony{}, fmt.Errorf("auth: list credentials for registration: %w", err)
	}
	options, ceremony, err := s.webauthn.BeginRegistration(userID, userName, userDisplayName, existing)
	if err != nil {
		return nil, RegistrationCeremony{}, fmt.Errorf("auth: begin webauthn registration: %w", err)
	}
	return options, ceremony, nil
}

// FinishWebAuthnRegistration implements Authenticator.
func (s *Service) FinishWebAuthnRegistration(
	ctx context.Context,
	ceremony RegistrationCeremony,
	attestationResponse []byte,
) error {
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

// BeginWebAuthnLogin implements Authenticator.
func (s *Service) BeginWebAuthnLogin(ctx context.Context, email string) ([]byte, LoginCeremony, error) {
	identity, err := s.lookup.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, LoginCeremony{}, ErrInvalidCredentials
		}
		return nil, LoginCeremony{}, fmt.Errorf("auth: begin webauthn login: find email: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return nil, LoginCeremony{}, ErrUserInactive
	}

	credentials, err := s.credentials.FindCredentialsByUserID(ctx, identity.ID)
	if err != nil {
		return nil, LoginCeremony{}, fmt.Errorf("auth: list credentials for login: %w", err)
	}
	if len(credentials) == 0 {
		return nil, LoginCeremony{}, ErrCredentialNotFound
	}

	options, ceremony, err := s.webauthn.BeginLogin(identity.ID, credentials)
	if err != nil {
		return nil, LoginCeremony{}, fmt.Errorf("auth: begin webauthn login: %w", err)
	}
	return options, ceremony, nil
}

// FinishWebAuthnLogin implements Authenticator.
func (s *Service) FinishWebAuthnLogin(
	ctx context.Context,
	ceremony LoginCeremony,
	assertionResponse []byte,
	device DeviceInfo,
) (AuthResult, error) {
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

	identity, err := s.lookup.FindByID(ctx, ceremony.UserID)
	if err != nil {
		return AuthResult{}, fmt.Errorf("auth: finish webauthn login: find user: %w", err)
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
