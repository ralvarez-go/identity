package app

import (
	"context"

	"github.com/ralvarezdev/identity/auth"
)

// Login validates credentials and returns either a TokenPair (no 2FA) or an
// AuthResult with NeedsTwoFA=true and a PreAuthToken to pass to CompleteTwoFA.
func (a *App) Login(ctx context.Context, emailAddr, password string, device auth.DeviceInfo) (auth.AuthResult, error) {
	return a.authn.Authenticate(ctx, emailAddr, password, device)
}

// CompleteTwoFA exchanges a PreAuthToken and TOTP code (or backup code) for a
// real TokenPair, consuming the pre-auth token. The returned AuthResult carries
// the issued Pair and the authenticated User.
func (a *App) CompleteTwoFA(
	ctx context.Context,
	preAuthToken, code string,
	device auth.DeviceInfo,
) (auth.AuthResult, error) {
	return a.authn.CompleteTwoFA(ctx, preAuthToken, code, device)
}

// ValidateAccessToken verifies the JWT signature and checks revocation status.
// Returns Claims (containing UserID and JTI) for middleware use.
func (a *App) ValidateAccessToken(ctx context.Context, raw string) (auth.Claims, error) {
	return a.authn.ValidateAccess(ctx, raw)
}

// RefreshToken rotates the caller's refresh token and returns a new TokenPair.
// On ErrTokenReuse the auth domain automatically revokes all sessions for the
// affected user (token-theft defense).
func (a *App) RefreshToken(ctx context.Context, rawRefresh string, device auth.DeviceInfo) (auth.TokenPair, error) {
	return a.authn.Refresh(ctx, rawRefresh, device)
}

// Logout revokes the caller's current access token and refresh token.
func (a *App) Logout(ctx context.Context, accessTokenID, rawRefreshToken string) error {
	return a.authn.Logout(ctx, accessTokenID, rawRefreshToken)
}

// LogoutAll revokes every token issued for userID (password change, account
// take-over response, admin action).
func (a *App) LogoutAll(ctx context.Context, userID string) error {
	return a.authn.LogoutAll(ctx, userID)
}

// ListSessions returns the safe device-session view for userID.
// currentRefreshHash identifies the caller's own session so it can be marked.
func (a *App) ListSessions(ctx context.Context, userID, currentRefreshHash string) ([]auth.Session, error) {
	return a.authn.ListSessions(ctx, userID, currentRefreshHash)
}

// RevokeSession remotely revokes a specific session belonging to userID.
// Returns auth.ErrNotFound when the session does not belong to that user.
func (a *App) RevokeSession(ctx context.Context, userID, sessionID string) error {
	return a.authn.RevokeSession(ctx, userID, sessionID)
}

// GetUserPermissions returns the resolved set of permission codes for userID,
// reading from the permission cache before hitting the database.
func (a *App) GetUserPermissions(ctx context.Context, userID string) ([]string, error) {
	return a.authn.GetPermissionsForUser(ctx, userID)
}
