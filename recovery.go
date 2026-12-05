package identity

import (
	"context"
	"errors"
	"fmt"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

// RequestPasswordReset issues a password-reset OTT for the account matching
// emailAddr and sends it by email. Always returns success — even when no
// account exists — to prevent email enumeration.
//
// Timing: with the default inline mail an existing account costs an OTT write
// plus an SMTP round trip that an unknown address does not, which is a timing
// oracle. Set Config.AsyncMail to move that work off the request path so both
// cases cost one user lookup; delivery errors then go to Config.MailErrorHook. Issuing
// a new token invalidates earlier unused reset tokens of the account.
func (a *Service) RequestPasswordReset(ctx context.Context, emailAddr string) error {
	emailAddr = canonicalEmail(emailAddr)
	if err := a.allowFlow(ctx, FlowPasswordReset, emailAddr); err != nil {
		return fmt.Errorf("app: request password reset: %w", err)
	}
	u, err := a.users.GetByEmail(ctx, emailAddr)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("app: request password reset: %w", err)
	}

	return a.deliver(ctx, "request password reset", func(ctx context.Context) error {
		a.revokeOTTs(ctx, u.ID, auth.OTTPasswordReset)
		rawOTT, err := a.authn.IssueOTT(ctx, u.ID, auth.OTTPasswordReset, a.cfg.PasswordResetTTL)
		if err != nil {
			return fmt.Errorf("app: request password reset: issue OTT: %w", err)
		}
		return a.sendComposed(ctx, emailAddr, rawOTT, a.passwordResetBuilder(ctx))
	})
}

// ResetPassword validates rawToken, sets newPassword as the account's
// credential, and revokes all existing sessions. The identity check (a password
// that contains the account's email or name) needs the account, so it runs
// after the token is consumed: a password that fails it burns the token and the
// user must request a new link.
func (a *Service) ResetPassword(ctx context.Context, rawToken, newPassword string) error {
	if err := a.checkNewPassword(ctx, newPassword, "", ""); err != nil {
		return fmt.Errorf("app: reset password: validate policy: %w", err)
	}

	var userID string
	err := a.withinTx(ctx, func(ctx context.Context) error {
		consumed, consumeErr := a.authn.ConsumeOTT(ctx, rawToken, auth.OTTPasswordReset)
		if consumeErr != nil {
			return fmt.Errorf("consume token: %w", consumeErr)
		}
		userID = consumed

		u, getErr := a.users.GetByID(ctx, userID)
		if getErr != nil {
			return fmt.Errorf("get user: %w", getErr)
		}
		if policyErr := validatePasswordIdentity(newPassword, u.Email.String(), u.Name); policyErr != nil {
			return policyErr
		}
		hash, hashErr := a.authn.HashPassword(newPassword)
		if hashErr != nil {
			return fmt.Errorf("hash: %w", hashErr)
		}
		if err := a.users.SetPasswordHash(ctx, userID, hash); err != nil {
			return fmt.Errorf("set hash: %w", err)
		}
		if err := a.cancelEmailChange(ctx, userID); err != nil {
			return err
		}

		return a.appendEvent(ctx, EventUserPasswordReset, userID, eventPayload{UserID: userID})
	})
	if err != nil {
		return fmt.Errorf("app: reset password: %w", err)
	}
	runAfter(ctx, a.logger(), "reset password", a.cfg.hooks.afterResetPassword,
		ResetPasswordEvent{UserID: userID})

	// Any other link mailed for this account is now stale.
	a.revokeOTTs(ctx, userID, auth.OTTPasswordReset, auth.OTTEmailChange, auth.OTTMagicLink, auth.OTTEmailCode)

	if err := a.revokeAllCredentials(ctx, userID); err != nil {
		return fmt.Errorf("app: reset password: logout all: %w", err)
	}

	return nil
}
