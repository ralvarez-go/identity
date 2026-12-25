package identity

import (
	"strings"
	"context"
	"fmt"
	"log/slog"
	"time"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

// Login validates credentials and returns either a TokenPair (no 2FA) or an
// AuthResult with NeedsTwoFA=true and a PreAuthToken to pass to CompleteTwoFA.
// On success the stored password hash is silently upgraded when it was made at
// a weaker cost than the current hasher (best effort; a failure never fails
// the login).
//
// It is LoginWithChallenge without the step-up proof.
func (a *Service) Login(ctx context.Context, emailAddr, password string, device auth.DeviceInfo) (auth.Result, error) {
	return a.login(ctx, emailAddr, password, "", device)
}

// LoginWithChallenge is Login carrying the proof a step-up challenge demanded
// (identity.WithStepUp): challenge is the value the client obtained from its
// provider, such as a CAPTCHA response token. While the address is within the
// configured budget, and when no challenge is configured, it is ignored, so a
// route may always pass it. Over the budget, Login returns
// auth.ErrChallengeRequired.
func (a *Service) LoginWithChallenge(
	ctx context.Context,
	emailAddr, password string,
	device auth.DeviceInfo,
	challenge string,
) (auth.Result, error) {
	return a.login(ctx, emailAddr, password, challenge, device)
}

// login is the shared body of Login and LoginWithChallenge.
func (a *Service) login(
	ctx context.Context,
	emailAddr, password, challenge string,
	device auth.DeviceInfo,
) (result auth.Result, err error) {
	start := time.Now()
	emailAddr = canonicalEmail(emailAddr)
	defer func() {
		a.observeScopeRefusal(ctx, ScopeOperationLogin, err)
		a.observe(ctx, func(o Observer) {
			o.Login(ctx, LoginObservation{
				Duration: time.Since(start), Method: LoginMethodPassword, Outcome: loginOutcome(err, result),
			})
		})
	}()
	if err := runBefore(ctx, "app: login", a.cfg.hooks.beforeLogin,
		LoginInput{Email: emailAddr, Device: device}); err != nil {
		return auth.Result{}, err
	}
	result, err = a.authenticate(ctx, emailAddr, password, challenge, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: login: %w", err)
	}
	a.maintainPassword(ctx, emailAddr, password)
	if !result.NeedsTwoFA {
		a.fireAfterLogin(ctx, result, emailAddr, device, false)
	}
	return result, nil
}

// authenticate runs the credentials through the authenticator, carrying the
// step-up proof when it offers the optional challenge surface.
func (a *Service) authenticate(
	ctx context.Context,
	emailAddr, password, challenge string,
	device auth.DeviceInfo,
) (auth.Result, error) {
	if c, ok := a.authn.(auth.ChallengeAuthenticator); ok {
		result, err := c.AuthenticateWithChallenge(ctx, emailAddr, password, challenge, device)
		if err != nil {
			return auth.Result{}, fmt.Errorf("app: authenticate with challenge: %w", err)
		}

		return result, nil
	}

	result, err := a.authn.Authenticate(ctx, emailAddr, password, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: authenticate: %w", err)
	}

	return result, nil
}

// maintainPassword runs the two best-effort password tasks a successful
// credential check enables with one load of the account: rehashing a stale hash
// and queueing the breach re-check when it is due. Both are silent — the login
// already succeeded — and an account deleted between the check and here is not
// an error.
func (a *Service) maintainPassword(ctx context.Context, emailAddr, password string) {
	recheck := a.cfg.passwordRecheck != nil && a.recheck != nil
	u, err := a.users.GetByEmail(ctx, emailAddr)
	if err != nil {
		if recheck {
			a.logger().WarnContext(ctx, "identity: password re-check: load user", slog.Any("error", err))
		}
		return
	}
	a.rehashPassword(ctx, u, password)
	if recheck {
		a.schedulePasswordRecheck(ctx, u, password)
	}
}

// rehashPassword re-hashes password and stores it when the user's current
// hash is stale per the hasher's NeedsRehash. The password has just been
// verified, so this is the only moment the plain text is available. Every
// failure is swallowed: the login already succeeded and the upgrade is retried
// on the next one.
func (a *Service) rehashPassword(ctx context.Context, u user.User, password string) {
	if !a.authn.NeedsRehash(u.PasswordHash) {
		return
	}
	// The hash may have changed since Authenticate verified password (a
	// concurrent ChangePassword/ResetPassword); never replace a newer password
	// with a hash of the one it superseded.
	if a.authn.VerifyPassword(password, u.PasswordHash) != nil {
		return
	}
	hash, err := a.authn.HashPassword(password)
	if err != nil {
		return
	}
	// Compare-and-swap on the hash just read, so a password changed in the
	// meantime is never overwritten by a hash of the old one.
	if swapper, ok := a.users.(user.PasswordSwapper); ok {
		_ = swapper.SwapPasswordHash(ctx, u.ID, u.PasswordHash, hash)
		return
	}
	_ = a.users.SetPasswordHash(ctx, u.ID, hash)
}

// CompleteTwoFA exchanges a PreAuthToken and TOTP code (or backup code) for a
// real TokenPair, consuming the pre-auth token. The returned AuthResult carries
// the issued Pair and the authenticated User.
func (a *Service) CompleteTwoFA(
	ctx context.Context,
	preAuthToken, code string,
	device auth.DeviceInfo,
) (result auth.Result, err error) {
	start := time.Now()
	defer func() {
		a.observeScopeRefusal(ctx, ScopeOperationCompleteTwoFA, err)
		a.observe(ctx, func(o Observer) {
			o.Login(ctx, LoginObservation{
				Duration: time.Since(
					start,
				),
				Method:  LoginMethodPassword,
				Outcome: twoFAOutcome(err),
				TwoFA:   true,
			})
		})
	}()
	result, err = a.authn.CompleteTwoFA(ctx, preAuthToken, code, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: complete two fa: %w", err)
	}
	a.fireAfterLogin(ctx, result, "", device, true)
	return result, nil
}

// fireAfterLogin runs the After login hooks for a signed-in result. The
// address is the one the caller typed unless the result names the account.
func (a *Service) fireAfterLogin(
	ctx context.Context,
	result auth.Result,
	emailAddr string,
	device auth.DeviceInfo,
	twoFA bool,
) {
	ev := LoginEvent{Email: emailAddr, Device: device, TwoFA: twoFA}
	if result.User != nil {
		ev.UserID, ev.Email = result.User.ID, result.User.Email
		if a.events != nil {
			if err := a.withinTx(ctx, func(txCtx context.Context) error {
				return a.appendEvent(txCtx, EventSecurityNewLogin, result.User.ID, eventPayload{
					UserID:      result.User.ID,
					DeviceClass: coarseDeviceClass(device),
				})
			}); err != nil {
				a.logger().WarnContext(ctx, "append security.new_login event failed", "error", err)
			}
		}
	}
	runAfter(ctx, a.logger(), "login", a.cfg.hooks.afterLogin, ev)
}

func coarseDeviceClass(device auth.DeviceInfo) string {
	ua := strings.ToLower(device.UserAgent)
	switch {
	case ua == "":
		return "unknown"
	case strings.Contains(ua, "ipad") || strings.Contains(ua, "tablet"):
		return "tablet"
	case strings.Contains(ua, "mobile") || strings.Contains(ua, "android") || strings.Contains(ua, "iphone"):
		return "mobile"
	default:
		return "desktop"
	}
}

// ValidateAccessToken verifies the JWT signature and checks revocation status.
// Returns Claims (containing UserID and JTI) for middleware use.
func (a *Service) ValidateAccessToken(ctx context.Context, raw string) (auth.Claims, error) {
	claims, err := a.authn.ValidateAccess(ctx, raw)
	if err != nil {
		a.observeScopeRefusal(ctx, ScopeOperationValidateAccess, err)
		return auth.Claims{}, fmt.Errorf("app: validate access: %w", err)
	}
	return claims, nil
}

// RefreshToken rotates the caller's refresh token and returns a new TokenPair.
// On ErrTokenReuse the auth domain automatically revokes all sessions for the
// affected user (token-theft defense).
func (a *Service) RefreshToken(
	ctx context.Context,
	rawRefresh string,
	device auth.DeviceInfo,
) (pair auth.TokenPair, err error) {
	start := time.Now()
	defer func() {
		a.observeScopeRefusal(ctx, ScopeOperationRefresh, err)
		a.observe(ctx, func(o Observer) {
			o.Refresh(ctx, RefreshObservation{Duration: time.Since(start), Outcome: refreshOutcome(err)})
		})
	}()
	pair, err = a.authn.Refresh(ctx, rawRefresh, device)
	if err != nil {
		return auth.TokenPair{}, fmt.Errorf("app: refresh token: %w", err)
	}
	return pair, nil
}

// Logout revokes the caller's current access token and refresh token.
func (a *Service) Logout(ctx context.Context, accessTokenID, rawRefreshToken string) error {
	return a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.authn.Logout(ctx, accessTokenID, rawRefreshToken); err != nil {
			return fmt.Errorf("app: logout: %w", err)
		}
		if accessTokenID != "" {
			return a.appendEvent(ctx, EventTokenRevoked, accessTokenID, eventPayload{
				JTI:    accessTokenID,
				Reason: "logout",
			})
		}
		return nil
	})
}

// LogoutAll revokes every credential issued for userID — sessions and, when
// configured, personal access tokens (password change, account take-over
// response, admin action).
func (a *Service) LogoutAll(ctx context.Context, userID string) error {
	if err := a.revokeAllCredentials(ctx, userID); err != nil {
		return fmt.Errorf("app: logout all: %w", err)
	}
	return nil
}

// ListSessions returns the safe device-session view for userID.
// currentRefreshToken is the caller's raw refresh token (as read from its
// cookie); it is resolved to the caller's own session so that session is
// marked Current. Pass "" when it is unavailable.
func (a *Service) ListSessions(ctx context.Context, userID, currentRefreshToken string) ([]auth.Session, error) {
	sessions, err := a.authn.ListSessions(ctx, userID, currentRefreshToken)
	if err != nil {
		return nil, fmt.Errorf("app: list sessions: %w", err)
	}
	return sessions, nil
}

// RevokeSession remotely revokes a specific session belonging to userID.
// Returns auth.ErrNotFound when the session does not belong to that user.
func (a *Service) RevokeSession(ctx context.Context, userID, sessionID string) error {
	return a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.authn.RevokeSession(ctx, userID, sessionID); err != nil {
			return fmt.Errorf("app: revoke session: %w", err)
		}
		return a.appendEvent(ctx, EventTokenRevoked, userID, eventPayload{
			UserID:    userID,
			SessionID: sessionID,
			Reason:    "session_revoked",
		})
	})
}

// GetUserPermissions returns the resolved set of permission codes for userID,
// reading from the permission cache before hitting the database.
func (a *Service) GetUserPermissions(ctx context.Context, userID string) ([]string, error) {
	perms, err := a.authn.GetPermissionsForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("app: get permissions: %w", err)
	}
	return perms, nil
}

// poolSessions returns the pool-wide session surface, or auth.ErrUnsupported when the configured
// authenticator does not offer it.
//
//nolint:ireturn // probes an optional port; the interface is the point
func (a *Service) poolSessions() (auth.PoolSessionManager, error) {
	m, ok := a.authn.(auth.PoolSessionManager)
	if !ok {
		return nil, auth.ErrUnsupported
	}
	return m, nil
}

// ListPoolSessions returns one page of the pool's active sessions across all its users and the
// cursor of the next page ("" on the last). It returns auth.ErrUnsupported over a store that
// cannot list them (the Postgres store can).
func (a *Service) ListPoolSessions(
	ctx context.Context, poolID, after string, limit int,
) ([]auth.PoolSession, string, error) {
	m, err := a.poolSessions()
	if err != nil {
		return nil, "", err
	}
	sessions, next, err := m.ListPoolSessions(ctx, poolID, after, limit)
	if err != nil {
		return nil, "", fmt.Errorf("app: list pool sessions: %w", err)
	}
	return sessions, next, nil
}

// CountPoolSessions counts the pool's active sessions.
func (a *Service) CountPoolSessions(ctx context.Context, poolID string) (int, error) {
	m, err := a.poolSessions()
	if err != nil {
		return 0, err
	}
	n, err := m.CountPoolSessions(ctx, poolID)
	if err != nil {
		return 0, fmt.Errorf("app: count pool sessions: %w", err)
	}
	return n, nil
}

// RevokePoolSession revokes one session of the pool (its refresh token; access tokens already
// issued stay valid until they expire, as with RevokeSession). It returns auth.ErrNotFound when
// the session is not an active one of the pool.
func (a *Service) RevokePoolSession(ctx context.Context, poolID, sessionID string) error {
	m, err := a.poolSessions()
	if err != nil {
		return err
	}
	if err := m.RevokePoolSession(ctx, poolID, sessionID); err != nil {
		return fmt.Errorf("app: revoke pool session: %w", err)
	}
	return nil
}

// RevokePoolSessions ends every session of the pool and revokes the access tokens of the users who
// had one. It reports how many sessions ended.
func (a *Service) RevokePoolSessions(ctx context.Context, poolID string) (int, error) {
	m, err := a.poolSessions()
	if err != nil {
		return 0, err
	}
	n, err := m.RevokePoolSessions(ctx, poolID)
	if err != nil {
		return n, fmt.Errorf("app: revoke pool sessions: %w", err)
	}
	return n, nil
}
