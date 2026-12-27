// Package auth owns authentication, session lifecycle, TOTP/2FA, and RBAC.
// It declares all driven ports as Go interfaces; concrete implementations live
// in adapter subpackages (jwt/, password/, totp/, postgres/, cache/).
//
// Dependency rule: auth never imports the user package. The seam is the
// UserLookup port (lookup.go), satisfied by an ACL adapter in internal/acl/.
package auth

import (
	"fmt"
	"time"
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
// SessionKind tells whether a session is a platform sign-in or an OAuth grant.
type SessionKind string

const (
	// SessionKindPlatform is a signed-in client session of an application.
	SessionKindPlatform SessionKind = "platform"
	// SessionKindOAuth is a connected OAuth 2.1 app (one refresh-token family).
	SessionKindOAuth SessionKind = "oauth"
)

type Session struct {
	CreatedAt       time.Time
	LastUsedAt      time.Time
	ID              string
	UserAgent       string
	IP              string
	Kind            SessionKind
	ApplicationID   string
	ApplicationName string
	ClientID        string
	ClientName      string
	Resource        string
	Scopes          []string
	Current         bool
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
	return fmt.Errorf("%w: must be at least %d characters", ErrShortPassword, minLen)
}
