// Package auth owns authentication, session lifecycle, TOTP/2FA, and RBAC.
// It declares all driven ports as Go interfaces; concrete implementations live
// in adapter subpackages (jwt/, password/, totp/, postgres/, cache/).
//
// Dependency rule: auth never imports the user package. The seam is the
// UserLookup port (lookup.go), satisfied by an ACL adapter in internal/acl/.
package auth

import (
	"errors"
	"fmt"
	"time"
)

// Sentinel errors — wrap one of these in HTTP handlers to map to status codes.
var (
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	ErrTokenExpired       = errors.New("auth: token expired")
	ErrTokenRevoked       = errors.New("auth: token revoked")
	ErrTokenInvalid       = errors.New("auth: token invalid")
	ErrTokenUsed          = errors.New("auth: token already used")
	// ErrTokenReuse signals that a refresh token was presented after already
	// being rotated — a strong signal of token theft. On receipt, the caller
	// must revoke every token in the user's rotation lineage.
	ErrTokenReuse = errors.New("auth: refresh token reuse detected")
	// ErrTokenRotated is returned instead of ErrTokenReuse when Config.RefreshReuseGrace
	// is set and a refresh token that was just rotated is presented again within
	// the grace window: the usual cause is two tabs refreshing at once, not theft.
	// Nothing is revoked; the caller should retry with the refresh token its
	// cookie now holds, which the winning request set.
	ErrTokenRotated = errors.New("auth: refresh token was just rotated")
	ErrLockedOut    = errors.New("auth: too many failed attempts")
	// ErrChallengeRequired is returned by Authenticate (and
	// AuthenticateWithChallenge) when an address has spent its unproven login
	// budget (Config.StepUpAfter wrong passwords across client IPs) and the
	// request carried no acceptable proof. It is not a credential failure: ask
	// the client for a fresh proof (a CAPTCHA response token, say) and retry.
	// A rejected proof is wrapped with it, and nothing was verified or counted.
	ErrChallengeRequired = errors.New("auth: step-up challenge required")
	// ErrChallengeConfig is returned by Service.Validate for a step-up setting
	// that cannot work: a negative Config.StepUpAfter, or a positive one with
	// no ChallengeVerifier wired through WithExtensions.
	ErrChallengeConfig = errors.New("auth: invalid step-up challenge configuration")
	ErrUserInactive    = errors.New("auth: account inactive or unverified")
	// ErrUnavailable signals that a backing store or dependency could not be
	// reached, so a verifier answers retry (5xx), never a credential failure
	// (401).
	ErrUnavailable         = errors.New("auth: unavailable")
	ErrNotFound            = errors.New("auth: not found")
	ErrEmailTaken          = errors.New("auth: email already taken")
	ErrRoleNotFound        = errors.New("auth: role not found")
	ErrRoleCodeTaken       = errors.New("auth: role code already taken")
	ErrPermissionNotFound  = errors.New("auth: permission not found")
	ErrPermissionCodeTaken = errors.New("auth: permission code already taken")
	// ErrAccountNotFound is returned when no linked provider account matches
	// the lookup, or when DeleteAccount targets an account the caller does not
	// own.
	ErrAccountNotFound = errors.New("auth: account not found")
	// ErrAccountAlreadyLinked is returned when a provider subject is already
	// linked to a user in the pool.
	ErrAccountAlreadyLinked = errors.New("auth: provider account already linked")
	// ErrLastSignInMethod is returned when removing a passkey or unlinking an
	// account would leave the user with no way to sign in.
	ErrLastSignInMethod   = errors.New("auth: that is the user's last sign-in method")
	ErrTOTPInvalid        = errors.New("auth: invalid TOTP or backup code")
	ErrTOTPAlreadyEnabled = errors.New("auth: TOTP already enabled")
	ErrTOTPNotEnabled     = errors.New("auth: TOTP not enabled")
	ErrBackupCodeInvalid  = errors.New("auth: backup code invalid or already used")
	ErrCredentialNotFound = errors.New("auth: webauthn credential not found")
	// ErrWebAuthnVerificationFailed covers every way a WebAuthn ceremony can
	// fail to verify: expired or mismatched ceremony state, and invalid
	// attestation/assertion signatures. Callers map it to a single 400/401 —
	// the FIDO2-level distinction is not actionable for the end user.
	ErrWebAuthnVerificationFailed = errors.New("auth: webauthn ceremony verification failed")

	// ErrWebAuthnCloneDetected is joined with ErrWebAuthnVerificationFailed
	// when the authenticator reports a sign-count regression (clone warning).
	ErrWebAuthnCloneDetected = errors.New("auth: webauthn authenticator may be cloned")

	// ErrTooManyCredentials is returned when registering another WebAuthn
	// credential would exceed Config.MaxCredentialsPerUser.
	ErrTooManyCredentials = errors.New("auth: too many webauthn credentials")

	// ErrPasswordTooLong is returned when a password exceeds MaxPasswordBytes
	// (the bcrypt input limit) instead of surfacing a hasher failure.
	ErrPasswordTooLong = errors.New("auth: password too long")

	// ErrUnsupported is returned by optional Service operations whose backing
	// port does not implement the required optional interface.
	ErrUnsupported = errors.New("auth: operation not supported by the configured ports")

	// ErrCeremonyStoreRequired is returned by the WebAuthn Begin*/Finish*
	// methods (and by Service.Validate) when Config.RequireCeremonyStore is set
	// but no CeremonyStore was wired through WithExtensions.
	ErrCeremonyStoreRequired = errors.New("auth: webauthn ceremony store required but not configured")

	// ErrCeremonyTampered is returned when signed ceremony state (see
	// Config.CeremonySigningKey) is missing its signature, fails verification,
	// or has expired. It is joined with ErrWebAuthnVerificationFailed, so
	// callers that already map that sentinel keep working.
	ErrCeremonyTampered = errors.New("auth: webauthn ceremony state tampered or expired")

	// ErrCeremonyUserMismatch is returned by FinishWebAuthnRegistrationFor and
	// FinishWebAuthnLoginFor when the ceremony belongs to a different user
	// than the authenticated one. It is joined with
	// ErrWebAuthnVerificationFailed.
	ErrCeremonyUserMismatch = errors.New("auth: webauthn ceremony belongs to another user")

	// ErrKeyTooShort is returned when Config.BackupCodePepper or
	// Config.CeremonySigningKey is set but shorter than MinSecretKeyBytes.
	ErrKeyTooShort = errors.New("auth: secret key shorter than the 32-byte minimum")

	// ErrUnknownKeyVersion is returned when a stored value or a signature names
	// a key version the configured keyring does not hold (never configured or
	// already retired), and by Service.Validate for a keyring whose current
	// version has no key. It fails closed: nothing is decrypted or accepted
	// with a different key.
	ErrUnknownKeyVersion = errors.New("auth: unknown or retired key version")

	// ErrApplicationMismatch is returned when a credential was issued for one
	// application and is presented at another (or for another), including a
	// token whose client_id names a different application than the request.
	ErrApplicationMismatch = errors.New("auth: credential belongs to another application")
	// ErrNotMember is returned when a user may not enter the application the
	// call acts for: no active membership of an invite-only application, or a
	// membership of another pool. A sign-in and a refresh both refuse with it.
	ErrNotMember = errors.New("auth: user may not enter this application")
	// ErrSharedScopeDenied is returned when a credential or a personal access
	// token asks for pool scope that the pool's ceiling or the application's
	// isolated flag forbids.
	ErrSharedScopeDenied = errors.New("auth: shared scope denied by the pool")
)

// UserIdentity is auth's narrow view of a user — NOT user.User.
// It contains only the fields the auth domain needs to make decisions, plus the
// display attributes (Email, Name) used to build the UserInfo returned on a
// successful authentication.
type UserIdentity struct {
	ID           string
	Email        string
	Name         string
	PasswordHash string
	TOTPSecret   string
	TOTPEnabled  bool
	// MustChangePassword is set when the breach re-check of the stored password
	// found it in the corpus; the sign-in succeeds and carries the flag.
	MustChangePassword bool
	Verified           bool
	Disabled           bool
}

// UserInfo is the client-safe projection of a user returned alongside a
// successful authentication, so callers can render the signed-in user without a
// second lookup. It deliberately excludes all credential material.
type UserInfo struct {
	ID    string
	Email string
	Name  string
	// MustChangePassword asks the client to change the password before doing
	// anything else. It is set by the background breach re-check.
	MustChangePassword bool
}

// Claims carries verified assertions extracted from a valid access token.
// TokenID is the JWT jti claim used for per-token revocation lookups;
// IssuedAt is the iat claim, compared against a user's invalidation epoch.
type Claims struct {
	// Scopes narrows a credential to these permission codes; nil means no
	// narrowing (a session token, or a personal access token created without
	// scopes). A middleware checks the codes against the permissions the user
	// holds: a scope never grants one.
	Scopes   *PermissionScopes
	IssuedAt time.Time // iat — compared to RevocationChecker.InvalidBefore
	// AuthTime is auth_time: when the user actually authenticated, carried
	// across refresh rotations so RequireFresh can measure session freshness.
	// Zero on tokens minted before the claim existed.
	AuthTime time.Time
	Subject  string
	UserID   string
	// ClientID is the client_id claim of the JWT access-token profile
	// (RFC 9068): the id of the application the token was minted for, which plays
	// the client id in this deployment. A token is accepted only while the request
	// acts for that same application; empty on a token minted before the claim
	// existed, which a strict multi-pool issuer refuses.
	ClientID string
	// Actor is the id of the administrator acting as UserID under an
	// impersonation token (the "act" claim of RFC 8693); empty for an ordinary
	// session. Code that must not run under an impersonation checks it, or gets
	// ErrImpersonated from RequireFresh.
	Actor   string
	TokenID string // jti — passed to AccessTokenStore.IsActive
}

// PermissionScopes is the narrowing a personal access token carries: the
// permission codes it may exercise. It is a pointer field so a credential with
// no narrowing costs one word and no slice header.
type PermissionScopes struct {
	// Codes are the permission codes the credential is limited to.
	Codes []string
}

// AccessToken represents one issued access credential.
// Raw is the signed JWT returned to the client; it is transient and never
// persisted. Hash is SHA-256(Raw) and is the only value stored in the DB.
type AccessToken struct {
	ExpiresAt time.Time
	RevokedAt *time.Time
	ID        string
	UserID    string
	PoolID    string
	// AppID is the application the token was minted for; Shared is the pool's
	// session policy at issue time, narrowed by the application's isolated flag.
	AppID  string
	Raw    string // transient — never persisted
	Hash   string // SHA-256(Raw)
	Shared bool
}

// DeviceInfo carries the caller's device context, stored with the refresh
// token so ListSessions can show a meaningful "manage your devices" view.
type DeviceInfo struct {
	UserAgent string
	IP        string
}

// RefreshToken represents one session. RotatedFromID tracks the replacement
// lineage for token-reuse detection.
// Raw is the opaque random value returned to the client; Hash is stored.
type RefreshToken struct {
	CreatedAt     time.Time
	ExpiresAt     time.Time
	RevokedAt     *time.Time
	RotatedFromID *string
	// SessionStartedAt is when the session's first token was issued, carried
	// across rotations so Config.MaxSessionAge can be enforced. Zero means
	// "unknown": readers fall back to CreatedAt.
	SessionStartedAt time.Time
	ID               string
	UserID           string
	PoolID           string
	// AppID and Shared are the application the session was opened at and the
	// pool's sharing policy at issue time.
	AppID     string
	Raw       string // transient — never persisted
	Hash      string // SHA-256(Raw)
	UserAgent string
	IP        string
	Shared    bool
	// Rotated is set by stores on read when a child token was issued from
	// this one by rotation. A revoked token is only evidence of theft when it
	// was rotated; one revoked by logout has no child.
	Rotated bool
}

// Session is the safe, user-facing projection of an active RefreshToken,
// suitable for display in a "manage your devices" UI.
type Session struct {
	CreatedAt  time.Time
	LastUsedAt time.Time
	ID         string
	UserAgent  string
	IP         string
	Current    bool
}

// TokenPair holds the raw credentials returned to a client on successful auth.
// Both values are never stored; only their hashes are persisted.
type TokenPair struct {
	Access  string // raw JWT
	Refresh string // raw opaque token
}

type (
	// OneTimeToken is a single-use credential for email verification or password reset.
	// Raw is the plain-text token included in emails; Hash is the stored value.
	OneTimeToken struct {
		ExpiresAt time.Time
		UsedAt    *time.Time
		ID        string
		UserID    string
		PoolID    string
		// AppID and Shared bind the token to the application that issued it.
		AppID  string
		Kind   OTTKind
		Raw    string // transient — never persisted
		Hash   string // SHA-256(Raw)
		Shared bool
	}

	// BackupCode is a single-use TOTP recovery code.
	// Raw codes are shown to the user exactly once at generation time.
	BackupCode struct {
		UsedAt *time.Time
		ID     string
		UserID string
		Hash   string // SHA-256(raw code)
	}

	// TOTPSetup is returned by GenerateTOTPSetup. The caller must store Secret
	// (via user.UserService.SetTOTPSecret) and persist BackupCodes hashes
	// (via Authenticator.StoreBackupCodes) before the setup can be activated.
	// BackupCodes contains the raw codes shown once to the user.
	TOTPSetup struct {
		Secret string
		// SealedSecret is the value to persist as the user's TOTP secret. It
		// equals Secret unless a SecretBox is configured, in which case it is
		// the encrypted form. Secret itself is only for display/QR.
		SealedSecret string
		QRURL        string
		BackupCodes  []string // raw codes — show once, never store raw
	}

	// Role is an RBAC role entity identified by a human-readable code.
	Role struct {
		Description *string
		ID          string
		Code        string
		Name        string
	}

	// Permission is an RBAC permission entity identified by a code string
	// (e.g. "orders:read", "products:write").
	Permission struct {
		Description *string
		ID          string
		Code        string
	}
)

// ErrPasswordTooShort returns an error describing the minimum password length requirement.
// minLen is checked by Service.ValidatePasswordPolicy; this error is returned
// when the plain-text password is too short.
func ErrPasswordTooShort(minLen int) error {
	return fmt.Errorf("auth: password must be at least %d characters", minLen)
}
