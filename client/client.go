// Package client is the identity surface an application depends on, split by
// capability so a handler asks for what it uses.
//
// The remote client of the identity service (go.ralva.dev/ralvapass/client)
// satisfies Service, and an application's test fake satisfies the capability
// it stands in for. The method names and types are this module's, so no
// adapter sits between the port and the client.
package client

import (
	"context"
	"time"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/user"
)

// Authenticator verifies the two credentials a request can carry: an access
// token (cookie or bearer) and a personal access token. It is what the Gin
// adapter's RequireAuth takes.
type Authenticator interface {
	ValidateAccessToken(ctx context.Context, raw string) (auth.Claims, error)
	AuthenticatePAT(ctx context.Context, raw string) (auth.Claims, error)
}

// Sessions signs a user in, refreshes and ends the session.
type Sessions interface { //nolint:interfacebloat // one method per session operation the auth routes drive
	Login(ctx context.Context, email, password string, device auth.DeviceInfo) (auth.Result, error)
	CompleteTwoFA(ctx context.Context, preAuthToken, code string, device auth.DeviceInfo) (auth.Result, error)
	RefreshToken(ctx context.Context, rawRefresh string, device auth.DeviceInfo) (auth.TokenPair, error)
	Logout(ctx context.Context, accessTokenID, rawRefreshToken string) error
	LogoutAll(ctx context.Context, userID string) error
	ListSessions(ctx context.Context, userID, currentRefreshToken string) ([]auth.Session, error)
	RevokeSession(ctx context.Context, userID, sessionID string) error
}

// Passwords changes and resets passwords.
type Passwords interface {
	ChangePassword(ctx context.Context, userID, currentPassword, newPassword, currentRefreshToken string) error
	RequestPasswordReset(ctx context.Context, email string) error
	ResetPassword(ctx context.Context, rawToken, newPassword string) error
}

// SecondFactors manages a user's TOTP.
type SecondFactors interface { //nolint:interfacebloat // one method per TOTP operation the account routes drive
	GenerateTOTP(ctx context.Context, userID string) (auth.TOTPSetup, error)
	EnableTOTP(ctx context.Context, userID, code string) error
	DisableTOTP(ctx context.Context, userID, password string) error
	GetTwoFAStatus(ctx context.Context, userID string) (bool, error)
}

// Passkeys manages a user's WebAuthn credentials and the passkey sign-in.
type Passkeys interface { //nolint:interfacebloat // one method per WebAuthn operation the account routes drive
	BeginWebAuthnRegistration(ctx context.Context, userID string) ([]byte, auth.RegistrationCeremony, error)
	FinishWebAuthnRegistrationFor(
		ctx context.Context, userID string, ceremony auth.RegistrationCeremony, attestation []byte,
	) error
	ListWebAuthnCredentials(ctx context.Context, userID string) ([]auth.Credential, error)
	DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error
	BeginWebAuthnLogin(ctx context.Context, email string) ([]byte, auth.LoginCeremony, error)
	FinishWebAuthnLoginFor(
		ctx context.Context, expectedUserID string, ceremony auth.LoginCeremony, assertion []byte, device auth.DeviceInfo,
	) (auth.Result, error)
}

// PATs manages personal access tokens.
type PATs interface { //nolint:interfacebloat // one method per personal-access-token operation the account routes drive
	CreatePAT(ctx context.Context, userID, name string, expiresAt *time.Time) (identity.CreatedPAT, error)
	// CreatePATWithPermissions is CreatePAT narrowed to permission codes the
	// caller holds; empty keeps the caller's full set.
	CreatePATWithPermissions(
		ctx context.Context, userID, name string, expiresAt *time.Time, permissions []string,
	) (identity.CreatedPAT, error)
	ListPATs(ctx context.Context, userID string) ([]pat.PersonalAccessToken, error)
	RevokePAT(ctx context.Context, id, userID string) error
}

// Users resolves and administers accounts.
type Users interface { //nolint:interfacebloat // one method per account lookup or administration operation
	GetUser(ctx context.Context, id string) (user.User, error)
	FindUserByEmail(ctx context.Context, email string) (user.User, error)
	GetUsersByIDs(ctx context.Context, ids []string) ([]user.User, error)
	CreateUser(ctx context.Context, email, password, name string) (user.User, error)
	UpdateUserName(ctx context.Context, userID, name string) error
	ListUsers(ctx context.Context, limit int, after user.Cursor) ([]user.User, error)
	SearchUsersByEmail(ctx context.Context, prefix string) ([]user.User, error)
	SuspendAccount(ctx context.Context, userID string) error
	ReactivateAccount(ctx context.Context, userID string) error
	AdminDeleteUser(ctx context.Context, userID string) error
	EnsureAdmin(ctx context.Context, email, password string) error
	// GrantMembership makes the account a member of this application, which
	// is invite-only: an account cannot sign in until it is one.
	GrantMembership(ctx context.Context, userID, grantedBy string) error
}

// Roles answers what a user may do.
type Roles interface {
	GetUserPermissions(ctx context.Context, userID string) ([]string, error)
	ListUserRoles(ctx context.Context, userID string) ([]auth.Role, error)
}

// Service is everything an application asks of the identity backend, for the
// wiring and the handlers that span several capabilities.
type Service interface { //nolint:interfacebloat // the union of the narrow capabilities above
	Authenticator
	Sessions
	Passwords
	SecondFactors
	Passkeys
	PATs
	Users
	Roles
}
