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

// Authenticator is the authentication domain service. It owns token lifecycle,
// session management, MFA, credential helpers, and permission resolution.
type Authenticator interface {
	// Authenticate validates email + password via UserLookup and either
	// returns a TokenPair (no 2FA) or a PreAuthToken (TOTP enabled).
	Authenticate(ctx context.Context, email, password string, device DeviceInfo) (AuthResult, error)

	// CompleteTwoFA exchanges a PreAuthToken and a TOTP code (or backup code)
	// for a real TokenPair, consuming the pre-auth token. The returned
	// AuthResult carries the issued Pair and the authenticated User.
	CompleteTwoFA(ctx context.Context, preAuthToken, code string, device DeviceInfo) (AuthResult, error)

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

	// Logout revokes the caller's current access token and refresh token.
	Logout(ctx context.Context, accessTokenID, rawRefreshToken string) error

	// LogoutAll revokes every token issued for userID.
	LogoutAll(ctx context.Context, userID string) error

	// ListSessions returns the safe session view for all active refresh tokens
	// belonging to userID. currentRefreshHash identifies the caller's session
	// so Session.Current can be set correctly.
	ListSessions(ctx context.Context, userID, currentRefreshHash string) ([]Session, error)

	// RevokeSession verifies that sessionID belongs to userID, then revokes it.
	// Returns ErrNotFound when the session is not found for that user.
	RevokeSession(ctx context.Context, userID, sessionID string) error

	// HashPassword derives a hash from the plain-text password.
	HashPassword(plain string) (string, error)

	// VerifyPassword checks plain against a stored hash.
	// Returns ErrInvalidCredentials on mismatch.
	VerifyPassword(plain, hash string) error

	// NeedsRehash reports whether the hash should be upgraded on next login.
	NeedsRehash(hash string) bool

	// ValidatePasswordPolicy returns a descriptive error when plain violates
	// the domain password rules (minimum length, etc.).
	ValidatePasswordPolicy(plain string) error

	// IssueOTT generates and persists a one-time token of the given kind and
	// TTL, returning the raw token value for inclusion in an email link.
	IssueOTT(ctx context.Context, userID string, kind OTTKind, ttl time.Duration) (string, error)

	// ConsumeOTT validates a raw OTT, marks it used, and returns the owning
	// userID. Returns ErrTokenInvalid, ErrTokenUsed, or ErrTokenExpired.
	ConsumeOTT(ctx context.Context, raw string, kind OTTKind) (userID string, err error)

	// StoreBackupCodes hashes rawCodes and persists them under userID.
	StoreBackupCodes(ctx context.Context, userID string, rawCodes []string) error

	// DeleteBackupCodes removes all backup codes for userID.
	DeleteBackupCodes(ctx context.Context, userID string) error

	// ValidateBackupCode checks and atomically consumes a backup code.
	// Returns ErrBackupCodeInvalid when absent or already used.
	ValidateBackupCode(ctx context.Context, userID, code string) error

	// CheckAttempts returns ErrLockedOut when the key has exceeded its limit.
	CheckAttempts(ctx context.Context, key string) error

	// RecordFailure increments the failure counter for key.
	RecordFailure(ctx context.Context, key string) error

	// ResetAttempts clears the counter for key on successful authentication.
	ResetAttempts(ctx context.Context, key string) error

	// GetPermissionsForUser resolves the full permission-code set for a user,
	// checking PermCachePort first and falling through to the database on miss.
	GetPermissionsForUser(ctx context.Context, userID string) ([]string, error)

	// InvalidatePermCache removes the cached permissions for userID, forcing
	// the next call to GetPermissionsForUser to hit the database.
	InvalidatePermCache(ctx context.Context, userID string) error

	// GenerateTOTPSetup generates a new TOTP key and raw backup codes.
	// The caller is responsible for persisting the secret (via
	// user.UserService.SetTOTPSecret) and the hashed codes (via
	// StoreBackupCodes) before the setup can be activated.
	GenerateTOTPSetup(ctx context.Context, accountName string) (TOTPSetup, error)

	// ValidateTOTPCode checks a TOTP code against the given base32 secret.
	ValidateTOTPCode(secret, code string) bool
}

// Service is the concrete implementation of Authenticator.
type Service struct {
	access    AccessTokenStore
	refresh   RefreshTokenStore
	otts      OTTStore
	backup    BackupCodeStore
	roles     RoleStore
	userRoles UserRoleStore
	perms     PermissionStore
	permCache PermCachePort
	preAuth   PreAuthStore
	issuer    TokenIssuer
	hasher    PasswordHasher
	lookup    UserLookup
	limiter   AttemptLimiter
	totp      TOTPPort
	cfg       Config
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
	cfg Config,
) *Service {
	return &Service{
		access:    access,
		refresh:   refresh,
		otts:      otts,
		backup:    backup,
		roles:     roles,
		userRoles: userRoles,
		perms:     perms,
		permCache: permCache,
		preAuth:   preAuth,
		issuer:    issuer,
		hasher:    hasher,
		lookup:    lookup,
		limiter:   limiter,
		totp:      totp,
		cfg:       cfg,
	}
}

// Authenticate implements Authenticator.
func (s *Service) Authenticate(ctx context.Context, email, password string, device DeviceInfo) (AuthResult, error) {
	if err := s.limiter.Check(ctx, email); err != nil {
		return AuthResult{}, err
	}

	identity, err := s.lookup.FindByEmail(ctx, email)
	if err != nil {
		_ = s.limiter.RecordFailure(ctx, email)
		if errors.Is(err, ErrNotFound) {
			return AuthResult{}, ErrInvalidCredentials
		}
		return AuthResult{}, err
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
		return AuthResult{}, err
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
		return Claims{}, err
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
	oldHash := hashToken(rawRefresh)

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
		return TokenPair{}, err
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
	refreshHash := hashToken(rawRefreshToken)
	rt, findErr := s.refresh.FindRefreshTokenByHash(ctx, refreshHash)
	if findErr != nil {
		if errors.Is(findErr, ErrNotFound) {
			return nil // already gone — that's fine
		}
		return findErr
	}
	return s.refresh.RevokeRefreshToken(ctx, rt.ID)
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

// ListSessions implements Authenticator.
func (s *Service) ListSessions(ctx context.Context, userID, currentRefreshHash string) ([]Session, error) {
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list sessions: %w", err)
	}
	for i, sess := range sessions {
		if sess.ID == currentRefreshHash {
			sessions[i].Current = true
		}
	}
	return sessions, nil
}

// RevokeSession implements Authenticator.
func (s *Service) RevokeSession(ctx context.Context, userID, sessionID string) error {
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("auth: list sessions for revoke: %w", err)
	}
	for _, sess := range sessions {
		if sess.ID == sessionID {
			return s.refresh.RevokeRefreshToken(ctx, sessionID)
		}
	}
	return ErrNotFound
}

// HashPassword implements Authenticator.
func (s *Service) HashPassword(plain string) (string, error) {
	return s.hasher.Hash(plain)
}

// VerifyPassword implements Authenticator.
func (s *Service) VerifyPassword(plain, hash string) error {
	return s.hasher.Verify(plain, hash)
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
		Hash:      hashToken(raw),
		ExpiresAt: time.Now().Add(ttl),
	}
	if err := s.otts.SaveOTT(ctx, t); err != nil {
		return "", fmt.Errorf("auth: save OTT: %w", err)
	}
	return raw, nil
}

// ConsumeOTT implements Authenticator.
func (s *Service) ConsumeOTT(ctx context.Context, raw string, kind OTTKind) (string, error) {
	t, err := s.otts.FindOTTByHash(ctx, hashToken(raw), kind)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", ErrTokenInvalid
		}
		return "", err
	}
	if t.UsedAt != nil {
		return "", ErrTokenUsed
	}
	if time.Now().After(t.ExpiresAt) {
		return "", ErrTokenExpired
	}
	if err := s.otts.MarkOTTUsed(ctx, t.ID); err != nil {
		return "", fmt.Errorf("auth: mark OTT used: %w", err)
	}
	return t.UserID, nil
}

// StoreBackupCodes implements Authenticator.
func (s *Service) StoreBackupCodes(ctx context.Context, userID string, rawCodes []string) error {
	hashes := make([]string, len(rawCodes))
	for i, code := range rawCodes {
		hashes[i] = hashToken(code)
	}
	return s.backup.SaveBackupCodes(ctx, userID, hashes)
}

// DeleteBackupCodes implements Authenticator.
func (s *Service) DeleteBackupCodes(ctx context.Context, userID string) error {
	return s.backup.DeleteAllBackupCodes(ctx, userID)
}

// ValidateBackupCode implements Authenticator.
func (s *Service) ValidateBackupCode(ctx context.Context, userID, code string) error {
	bc, err := s.backup.FindBackupCodeByHash(ctx, userID, hashToken(code))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrBackupCodeInvalid
		}
		return err
	}
	if bc.UsedAt != nil {
		return ErrBackupCodeInvalid
	}
	return s.backup.MarkBackupCodeUsed(ctx, bc.ID)
}

// CheckAttempts implements Authenticator.
func (s *Service) CheckAttempts(ctx context.Context, key string) error {
	return s.limiter.Check(ctx, key)
}

// RecordFailure implements Authenticator.
func (s *Service) RecordFailure(ctx context.Context, key string) error {
	return s.limiter.RecordFailure(ctx, key)
}

// ResetAttempts implements Authenticator.
func (s *Service) ResetAttempts(ctx context.Context, key string) error {
	return s.limiter.Reset(ctx, key)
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
	return s.permCache.Invalidate(ctx, userID)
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

func (s *Service) issuePreAuth(ctx context.Context, userID string) (string, error) {
	token := generateToken(TokenLength)
	if err := s.preAuth.Set(ctx, token, userID, s.cfg.PreAuthTTL); err != nil {
		return "", fmt.Errorf("auth: set pre-auth token: %w", err)
	}
	return token, nil
}
