package app

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/auth"
	"github.com/ralvarezdev/identity/user"
)

// ChangePassword verifies currentPassword, sets newPassword, and revokes every
// other session and any personal access tokens. The caller's own session,
// identified by currentRefreshToken (its raw refresh token), stays alive, but
// all access tokens are revoked — the caller must Refresh to get a new pair.
// When currentRefreshToken is empty or does not resolve to one of userID's
// active sessions, every session is revoked instead.
func (a *App) ChangePassword(
	ctx context.Context,
	userID, currentPassword, newPassword, currentRefreshToken string,
) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: change password: get user: %w", err)
	}

	// Verify current password and validate new password policy.
	if err := a.verifyAndValidatePassword(currentPassword, newPassword, u.PasswordHash); err != nil {
		return err
	}

	// Hash and persist the new password.
	if err := a.updatePasswordHash(ctx, userID, newPassword); err != nil {
		return err
	}

	// Revoke every other session; the caller's own survives.
	if err := a.revokeOtherCredentials(ctx, userID, currentRefreshToken); err != nil {
		return fmt.Errorf("app: change password: logout others: %w", err)
	}
	return nil
}

// verifyAndValidatePassword checks the current password and validates the new one.
func (a *App) verifyAndValidatePassword(currentPassword, newPassword, storedHash string) error {
	if err := a.authn.VerifyPassword(currentPassword, storedHash); err != nil {
		return fmt.Errorf("app: verify password: %w", err)
	}
	if err := a.authn.ValidatePasswordPolicy(newPassword); err != nil {
		return fmt.Errorf("app: validate password policy: %w", err)
	}
	return nil
}

// updatePasswordHash hashes the new password and stores it.
func (a *App) updatePasswordHash(ctx context.Context, userID, newPassword string) error {
	hash, err := a.authn.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("app: change password: hash: %w", err)
	}
	if err := a.users.SetPasswordHash(ctx, userID, hash); err != nil {
		return fmt.Errorf("app: change password: set hash: %w", err)
	}
	return nil
}

// RequestEmailChange records newEmailAddr as a pending change and sends a
// verification link to the new address. Returns user.ErrInvalidEmail for a
// malformed address.
//
// Earlier unused email-change tokens are not invalidated when a new one is
// issued (auth.OTTStore has no revoke-by-user operation); until it does, a
// token mailed for an abandoned address still confirms the latest pending one.
func (a *App) RequestEmailChange(ctx context.Context, userID, newEmailAddr string) error {
	// Reject a malformed address before touching any state.
	if _, err := user.NewEmail(newEmailAddr); err != nil {
		return fmt.Errorf("app: request email change: invalid email: %w", err)
	}

	// Record the pending email change in the user account.
	if err := a.users.RequestEmailChange(ctx, userID, newEmailAddr); err != nil {
		return fmt.Errorf("app: request email change: record pending: %w", err)
	}

	// Issue a one-time token for email verification.
	rawOTT, err := a.issueEmailChangeToken(ctx, userID)
	if err != nil {
		return err
	}

	// Send verification email to the new address.
	return a.sendComposed(ctx, newEmailAddr, rawOTT, a.compose.EmailChange)
}

// issueEmailChangeToken generates a one-time token for email verification.
func (a *App) issueEmailChangeToken(ctx context.Context, userID string) (string, error) {
	rawOTT, err := a.authn.IssueOTT(ctx, userID, auth.OTTEmailChange, a.cfg.EmailChangeTTL)
	if err != nil {
		return "", fmt.Errorf("app: request email change: issue OTT: %w", err)
	}
	return rawOTT, nil
}

// ConfirmEmailChange validates the OTT, swaps the pending email into the live
// email field, and revokes all sessions (new email = new identity assertion).
func (a *App) ConfirmEmailChange(ctx context.Context, rawToken string) error {
	// Validate token and extract the user ID.
	userID, err := a.authn.ConsumeOTT(ctx, rawToken, auth.OTTEmailChange)
	if err != nil {
		return fmt.Errorf("app: confirm email change: consume token: %w", err)
	}

	// Apply the pending email change and revoke all sessions.
	return a.completeEmailChange(ctx, userID)
}

// completeEmailChange updates the user's email and revokes all sessions.
func (a *App) completeEmailChange(ctx context.Context, userID string) error {
	if err := a.users.ConfirmEmailChange(ctx, userID); err != nil {
		return fmt.Errorf("app: confirm email change: %w", err)
	}
	if err := a.revokeAllCredentials(ctx, userID); err != nil {
		return fmt.Errorf("app: confirm email change: logout all: %w", err)
	}
	return nil
}

// SuspendAccount suspends the user and revokes all active sessions.
func (a *App) SuspendAccount(ctx context.Context, userID string) error {
	if err := a.users.Suspend(ctx, userID); err != nil {
		return fmt.Errorf("app: suspend account: %w", err)
	}
	if err := a.revokeAllCredentials(ctx, userID); err != nil {
		return fmt.Errorf("app: suspend account: logout all: %w", err)
	}
	return nil
}

// ReactivateAccount lifts a suspension — the user may log in again immediately.
func (a *App) ReactivateAccount(ctx context.Context, userID string) error {
	if err := a.users.Reactivate(ctx, userID); err != nil {
		return fmt.Errorf("app: reactivate account: %w", err)
	}
	return nil
}

// DeleteAccount verifies the user's password, soft-deletes the account (which
// scrubs PII), and revokes all sessions.
func (a *App) DeleteAccount(ctx context.Context, userID, password string) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: delete account: get user: %w", err)
	}
	if err := a.authn.VerifyPassword(password, u.PasswordHash); err != nil {
		return fmt.Errorf("app: delete account: verify password: %w", err)
	}
	if err := a.users.Delete(ctx, userID); err != nil {
		return fmt.Errorf("app: delete account: %w", err)
	}
	if err := a.revokeAllCredentials(ctx, userID); err != nil {
		return fmt.Errorf("app: delete account: logout all: %w", err)
	}
	return nil
}
