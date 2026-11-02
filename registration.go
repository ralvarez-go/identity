package identity

import (
	"context"
	"errors"
	"fmt"

	"go.ralvarez.dev/email"

	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/user"
)

// Register creates a new user account in StatusPending, issues an email
// verification OTT, and sends a verification email.
// Returns user.ErrEmailTaken when the address is already registered.
// Returns auth.ErrPasswordTooShort when the password does not meet policy.
func (a *Service) Register(ctx context.Context, emailAddr, password, name string) error {
	if err := runBefore(ctx, "app: register", a.cfg.hooks.beforeRegister,
		RegisterInput{Email: emailAddr, Name: name}); err != nil {
		return err
	}
	if err := a.allowFlow(ctx, FlowRegister, emailAddr); err != nil {
		return fmt.Errorf("app: register: %w", err)
	}
	if err := a.checkNewPassword(ctx, password, emailAddr, name); err != nil {
		return fmt.Errorf("app: register: validate password: %w", err)
	}
	hash, err := a.authn.HashPassword(password)
	if err != nil {
		return fmt.Errorf("app: register: hash password: %w", err)
	}

	em, err := user.NewEmail(emailAddr)
	if err != nil {
		return fmt.Errorf("app: register: invalid email: %w", err)
	}

	var u user.User
	err = a.withinTx(ctx, func(ctx context.Context) error {
		created, createErr := a.users.Create(ctx, em, hash, name)
		if createErr != nil {
			return fmt.Errorf("create user: %w", createErr)
		}
		u = created

		return a.appendEvent(ctx, EventUserRegistered, created.ID, eventPayload{UserID: created.ID})
	})
	if err != nil {
		if errors.Is(err, user.ErrEmailTaken) {
			// Do not reveal whether the address is already registered: answer
			// the same success for an existing account as for a new one.
			return nil
		}
		return fmt.Errorf("app: register: %w", err)
	}
	runAfter(ctx, a.logger(), "register", a.cfg.hooks.afterRegister,
		RegisterEvent{UserID: u.ID, Email: emailAddr, Name: name})

	rawOTT, err := a.authn.IssueOTT(ctx, u.ID, auth.OTTEmailVerification, a.cfg.EmailVerifyTTL)
	if err != nil {
		return fmt.Errorf("app: register: issue OTT: %w", err)
	}

	return a.sendComposed(ctx, emailAddr, rawOTT, a.verifyEmailBuilder(ctx))
}

// VerifyEmail validates a verification OTT and marks the account as verified.
func (a *Service) VerifyEmail(ctx context.Context, rawToken string) error {
	var userID string
	err := a.withinTx(ctx, func(ctx context.Context) error {
		consumed, consumeErr := a.authn.ConsumeOTT(ctx, rawToken, auth.OTTEmailVerification)
		if consumeErr != nil {
			return fmt.Errorf("consume token: %w", consumeErr)
		}
		userID = consumed
		if err := a.users.MarkVerified(ctx, userID); err != nil {
			return fmt.Errorf("mark verified: %w", err)
		}

		return a.appendEvent(ctx, EventUserEmailVerified, userID, eventPayload{UserID: userID})
	})
	if err != nil {
		return fmt.Errorf("app: verify email: %w", err)
	}
	a.revokeOTTs(ctx, userID, auth.OTTEmailVerification)

	return nil
}

// ResendVerification re-issues a verification email. Silently succeeds when
// the email does not match any pending account to avoid user enumeration. See
// Config.AsyncMail for removing the remaining timing difference.
func (a *Service) ResendVerification(ctx context.Context, emailAddr string) error {
	emailAddr = canonicalEmail(emailAddr)
	if err := a.allowFlow(ctx, FlowResendVerification, emailAddr); err != nil {
		return fmt.Errorf("app: resend verification: %w", err)
	}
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

	return a.deliver(ctx, "resend verification", func(ctx context.Context) error {
		a.revokeOTTs(ctx, u.ID, auth.OTTEmailVerification)
		rawOTT, err := a.authn.IssueOTT(ctx, u.ID, auth.OTTEmailVerification, a.cfg.EmailVerifyTTL)
		if err != nil {
			return fmt.Errorf("app: resend verification: issue OTT: %w", err)
		}
		return a.sendComposed(ctx, emailAddr, rawOTT, a.verifyEmailBuilder(ctx))
	})
}

// sendComposed builds a message via the configured EmailComposer and sends it.
// Email addresses coming from the DB have already been validated by
// user.NewEmail, so NewAddress errors here are internal.
func (a *Service) sendComposed(
	ctx context.Context,
	toAddr, token string,
	build func(email.Address, string) email.Message,
) error {
	to, err := email.NewAddress(toAddr, "")
	if err != nil {
		return fmt.Errorf("app: send email: bad address %q: %w", toAddr, err)
	}
	if err := a.mailer.Send(ctx, build(to, token)); err != nil {
		return fmt.Errorf("app: send email: %w", err)
	}
	return nil
}
