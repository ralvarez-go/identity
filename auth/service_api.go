package auth

import (
	"context"
	"time"
)

// CredentialAuthenticator exchanges credentials for either a token pair or a
// pending-2FA challenge.
type CredentialAuthenticator interface {
	// Authenticate validates email + password via UserLookup and either
	// returns a TokenPair (no 2FA) or a PreAuthToken (TOTP enabled).
	Authenticate(ctx context.Context, email, password string, device DeviceInfo) (Result, error)

	// CompleteTwoFA exchanges a PreAuthToken and a TOTP code (or backup code)
	// for a real TokenPair, consuming the pre-auth token. The returned
	// AuthResult carries the issued Pair and the authenticated User.
	CompleteTwoFA(ctx context.Context, preAuthToken, code string, device DeviceInfo) (Result, error)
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

// LoginThrottle rate-limits failed login attempts by address and client IP.
type LoginThrottle interface {
	// CheckAttempts returns ErrLockedOut when the attempts for email from ip
	// have exceeded their limit.
	CheckAttempts(ctx context.Context, email, ip string) error

	// RecordFailure increments the failure counter for email from ip.
	RecordFailure(ctx context.Context, email, ip string) error

	// ResetAttempts clears the counter for email from ip on a successful
	// authentication.
	ResetAttempts(ctx context.Context, email, ip string) error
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
	) (Result, error)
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
// identity.Service is its one in-repo consumer and genuinely needs all of it. Callers
// that only need a slice of this surface (e.g. an HTTP middleware that only
// validates access tokens) should depend on the narrower interface above
// that covers exactly what they call, not on Authenticator itself.
type Authenticator interface {
	SessionAuth
	CredentialSecurity
	MultiFactorAuth
}
