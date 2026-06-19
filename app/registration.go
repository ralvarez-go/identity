package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/email"

	"github.com/ralvarezdev/identity/auth"
	"github.com/ralvarezdev/identity/user"
)

// Register creates a new user account in StatusPending, issues an email
// verification OTT, and sends a verification email.
// Returns user.ErrEmailTaken when the address is already registered.
// Returns auth.ErrPasswordTooShort when the password does not meet policy.
func (a *App) Register(ctx context.Context, emailAddr, password, name string) error {
	if err := a.authn.ValidatePasswordPolicy(password); err != nil {
		return err
	}
	hash, err := a.authn.HashPassword(password)
	if err != nil {
		return fmt.Errorf("app: register: hash password: %w", err)
	}

	em, err := user.NewEmail(emailAddr)
	if err != nil {
		return err
	}

	u, err := a.users.Create(ctx, em, hash, name)
	if err != nil {
		return err
	}

	rawOTT, err := a.authn.IssueOTT(ctx, u.ID, auth.OTTEmailVerification, a.cfg.EmailVerifyTTL)
	if err != nil {
		return fmt.Errorf("app: register: issue OTT: %w", err)
	}

	return sendText(ctx, a.mailer, emailAddr, "Verify your email address",
		"Use this token to verify your email: "+rawOTT)
}

// VerifyEmail validates a verification OTT and marks the account as verified.
func (a *App) VerifyEmail(ctx context.Context, rawToken string) error {
	userID, err := a.authn.ConsumeOTT(ctx, rawToken, auth.OTTEmailVerification)
	if err != nil {
		return err
	}
	if err := a.users.MarkVerified(ctx, userID); err != nil {
		return fmt.Errorf("app: verify email: mark verified: %w", err)
	}
	return nil
}

// ResendVerification re-issues a verification email. Silently succeeds when
// the email does not match any pending account to avoid user enumeration.
func (a *App) ResendVerification(ctx context.Context, emailAddr string) error {
	u, err := a.users.GetByEmail(ctx, emailAddr)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil // do not reveal whether the email exists
		}
		return fmt.Errorf("app: resend verification: %w", err)
	}
	if u.Status != user.StatusPending {
		return nil // already verified or otherwise inactive — do nothing
	}

	rawOTT, err := a.authn.IssueOTT(ctx, u.ID, auth.OTTEmailVerification, a.cfg.EmailVerifyTTL)
	if err != nil {
		return fmt.Errorf("app: resend verification: issue OTT: %w", err)
	}

	return sendText(ctx, a.mailer, emailAddr, "Verify your email address",
		"Use this token to verify your email: "+rawOTT)
}

// sendText is a thin helper that constructs an email.Message from plain-text
// parameters and calls mailer.Send. Email addresses coming from the DB have
// already been validated by user.NewEmail, so NewAddress errors are internal.
func sendText(ctx context.Context, mailer email.Mailer, toAddr, subject, body string) error {
	to, err := email.NewAddress(toAddr, "")
	if err != nil {
		return fmt.Errorf("app: send email: bad address %q: %w", toAddr, err)
	}
	return mailer.Send(ctx, email.Message{
		To:      []email.Address{to},
		Subject: subject,
		Text:    body,
	})
}
