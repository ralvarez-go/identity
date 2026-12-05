package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

// passwordChangeSubject prefixes the attempt budget of ChangePassword.
const passwordChangeSubject = "password-change:"

// SuspendOptions are the details SuspendAccountFor records with a suspension.
type SuspendOptions struct {
	// Until is when the suspension ends; the zero value is open-ended. It must be
	// in the future. Once it has passed the account's next sign-in or refresh
	// reactivates it; no job is needed.
	Until time.Time
	// Reason is free text for administrators (at most user.MaxSuspensionReasonLen
	// bytes). It is not shown to the suspended user.
	Reason string
	// By identifies who suspended the account, for the administrators' view
	// (at most user.MaxSuspensionByLen bytes).
	By string
}

// passwordThrottle is the capability of the Authenticator to re-check a signed-in
// user's password under the attempt limiter. *auth.Service provides it.
type passwordThrottle interface {
	VerifyPasswordThrottled(ctx context.Context, subject, plain, hash string) error
}

// ChangePassword verifies currentPassword, sets newPassword, and revokes every
// other session and any personal access tokens. The caller's own session,
// identified by currentRefreshToken (its raw refresh token), stays alive, but
// all access tokens are revoked — the caller must Refresh to get a new pair.
// When currentRefreshToken is empty or does not resolve to one of userID's
// active sessions, every session is revoked instead.
//
// Wrong current passwords are counted per user by the attempt limiter; a spent
// budget is auth.ErrLockedOut. An Authenticator that cannot throttle the check is
// auth.ErrUnsupported.
func (a *Service) ChangePassword(
	ctx context.Context,
	userID, currentPassword, newPassword, currentRefreshToken string,
) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: change password: get user: %w", err)
	}

	// Verify current password and validate new password policy.
	if err := a.verifyAndValidatePassword(
		ctx,
		userID,
		currentPassword,
		newPassword,
		u.PasswordHash,
		u.Email.String(),
		u.Name,
	); err != nil {
		return err
	}

	// Hash and persist the new password.
	if err := a.updatePasswordHash(ctx, userID, newPassword); err != nil {
		return err
	}

	// An email change someone else started must not survive the new password.
	if err := a.cancelEmailChange(ctx, userID); err != nil {
		return fmt.Errorf("app: change password: %w", err)
	}

	// Links mailed before the change must not outlive it.
	a.revokeOTTs(ctx, userID, auth.OTTPasswordReset, auth.OTTEmailChange, auth.OTTMagicLink, auth.OTTEmailCode)
	a.revokeTrustedDevices(ctx, userID)

	// Revoke every other session; the caller's own survives.
	if err := a.revokeOtherCredentials(ctx, userID, currentRefreshToken); err != nil {
		return fmt.Errorf("app: change password: logout others: %w", err)
	}
	return nil
}

// cancelEmailChange drops userID's pending email change. An Accounts without
// user.PendingEmailManager has nothing to protect: ConfirmEmailChange refuses it.
func (a *Service) cancelEmailChange(ctx context.Context, userID string) error {
	pending, ok := a.users.(user.PendingEmailManager)
	if !ok {
		return nil
	}
	if err := pending.CancelEmailChange(ctx, userID); err != nil {
		return fmt.Errorf("cancel pending email change: %w", err)
	}

	return nil
}

// verifyAndValidatePassword checks the current password and validates the new one.
func (a *Service) verifyAndValidatePassword(
	ctx context.Context,
	userID, currentPassword, newPassword, storedHash, emailAddr, name string,
) error {
	throttle, ok := a.authn.(passwordThrottle)
	if !ok {
		return auth.ErrUnsupported
	}
	subject := passwordChangeSubject + userID
	if err := throttle.VerifyPasswordThrottled(ctx, subject, currentPassword, storedHash); err != nil {
		return fmt.Errorf("app: verify password: %w", err)
	}
	if err := a.checkNewPassword(ctx, newPassword, emailAddr, name); err != nil {
		return fmt.Errorf("app: validate password policy: %w", err)
	}
	return nil
}

// updatePasswordHash hashes the new password and stores it.
func (a *Service) updatePasswordHash(ctx context.Context, userID, newPassword string) error {
	hash, err := a.authn.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("app: change password: hash: %w", err)
	}
	if err := a.users.SetPasswordHash(ctx, userID, hash); err != nil {
		return fmt.Errorf("app: change password: set hash: %w", err)
	}
	return nil
}

// RequestEmailChangeFresh starts an email change for the signed-in user in
// claims, authorized with the access token's auth_time. It reports
// auth.ErrStaleSession when the last authentication is older than
// Config.FreshAgeEmailChange; the caller should ask the user to sign in again.
func (a *Service) RequestEmailChangeFresh(ctx context.Context, claims auth.Claims, newEmailAddr string) error {
	if err := auth.RequireFresh(claims, a.cfg.FreshAgeEmailChange); err != nil {
		return fmt.Errorf("app: request email change: %w", err)
	}

	return a.requestEmailChange(ctx, claims.UserID, newEmailAddr)
}

func (a *Service) requestEmailChange(ctx context.Context, userID, newEmailAddr string) error {
	if err := a.allowFlow(ctx, FlowEmailChange, userID); err != nil {
		return fmt.Errorf("app: request email change: %w", err)
	}
	// Reject a malformed address before touching any state, and carry the
	// canonical one from here on: the pending column, the notice to the old
	// address and the verification mail must agree with what a later sign-in
	// looks up.
	em, err := user.NewEmail(newEmailAddr)
	if err != nil {
		return fmt.Errorf("app: request email change: invalid email: %w", err)
	}
	newEmailAddr = em.String()
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: request email change: get user: %w", err)
	}

	// The confirmation token is bound to the address, and confirming it needs a
	// guarded write: refuse before recording a change that could never land.
	_, issuer, err := a.emailChangePorts()
	if err != nil {
		return fmt.Errorf("app: request email change: %w", err)
	}

	// Record the pending email change in the user account.
	if err := a.users.RequestEmailChange(ctx, userID, newEmailAddr); err != nil {
		return fmt.Errorf("app: request email change: record pending: %w", err)
	}

	// Earlier unused email-change tokens must not confirm the new address.
	a.revokeOTTs(ctx, userID, auth.OTTEmailChange)

	// Tell the current address first, so the owner can react while the change
	// is still unconfirmed.
	a.noticeOldAddress(ctx, "email change requested notice", u.Email.String(), newEmailAddr,
		a.emailChangeRequestedBuilder(ctx))

	// Issue a one-time token for email verification.
	rawOTT, err := a.issueEmailChangeToken(ctx, issuer, userID, newEmailAddr)
	if err != nil {
		return err
	}

	// Send verification email to the new address.
	return a.sendComposed(ctx, newEmailAddr, rawOTT, a.emailChangeBuilder(ctx))
}

// noticeOldAddress mails a notice about newAddress to the account's previous
// address. It is best effort: a failure goes to Config.MailErrorHook and never
// fails or delays the operation it reports on beyond the send itself.
func (a *Service) noticeOldAddress(ctx context.Context, op, oldAddress, newAddress string, build messageBuilder) {
	err := a.deliver(ctx, op, func(ctx context.Context) error {
		return a.sendComposed(ctx, oldAddress, newAddress, build)
	})
	if err != nil {
		a.reportMailError(ctx, op, err)
	}
}

// emailChangePorts returns the guarded writes and the bound-token issuer an email
// change needs, or auth.ErrUnsupported when a configured port lacks them.
//
//nolint:ireturn // the optional ports are interfaces by nature
func (a *Service) emailChangePorts() (user.PendingEmailManager, boundOTTIssuer, error) {
	pending, hasPending := a.users.(user.PendingEmailManager)
	issuer, hasIssuer := a.authn.(boundOTTIssuer)
	if !hasPending || !hasIssuer {
		return nil, nil, auth.ErrUnsupported
	}

	return pending, issuer, nil
}

// issueEmailChangeToken generates a one-time token that confirms newEmail only.
func (a *Service) issueEmailChangeToken(
	ctx context.Context, issuer boundOTTIssuer, userID, newEmail string,
) (string, error) {
	rawOTT, err := issuer.IssueBoundOTT(ctx, userID, auth.OTTEmailChange, a.cfg.EmailChangeTTL, newEmail)
	if err != nil {
		return "", fmt.Errorf("app: request email change: issue OTT: %w", err)
	}
	return rawOTT, nil
}

// ConfirmEmailChange validates the OTT, swaps the pending email into the live
// email field, and revokes all sessions (new email = new identity assertion).
// The token confirms only the address it was mailed to: when the pending address
// is another one, or the change was canceled, it is auth.ErrTokenInvalid.
func (a *Service) ConfirmEmailChange(ctx context.Context, rawToken string) error {
	pending, _, err := a.emailChangePorts()
	if err != nil {
		return fmt.Errorf("app: confirm email change: %w", err)
	}

	// Validate token and extract the user ID.
	userID, err := a.authn.ConsumeOTT(ctx, rawToken, auth.OTTEmailChange)
	if err != nil {
		return fmt.Errorf("app: confirm email change: consume token: %w", err)
	}

	// Remember the address being replaced to tell it afterwards.
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: confirm email change: get user: %w", err)
	}

	if u.PendingEmail == nil || !auth.OTTBoundTo(rawToken, *u.PendingEmail) {
		return fmt.Errorf("app: confirm email change: %w", auth.ErrTokenInvalid)
	}

	// Apply the pending email change and revoke all sessions.
	if err := a.completeEmailChange(ctx, pending, userID, *u.PendingEmail); err != nil {
		return err
	}
	a.noticeOldAddress(ctx, "email changed notice", u.Email.String(), *u.PendingEmail, a.emailChangedBuilder(ctx))

	return nil
}

// completeEmailChange updates the user's email and revokes all sessions.
func (a *Service) completeEmailChange(
	ctx context.Context, pending user.PendingEmailManager, userID, newEmail string,
) error {
	if err := pending.ConfirmEmailChangeTo(ctx, userID, newEmail); err != nil {
		if errors.Is(err, user.ErrStateConflict) {
			// The pending address moved between the check and the write.
			return fmt.Errorf("app: confirm email change: %w: %w", auth.ErrTokenInvalid, err)
		}

		return fmt.Errorf("app: confirm email change: %w", err)
	}
	// Links mailed to the replaced address die with it.
	a.revokeOTTs(ctx, userID, auth.OTTEmailChange, auth.OTTMagicLink, auth.OTTEmailCode, auth.OTTPasswordReset)
	if err := a.revokeAllCredentials(ctx, userID); err != nil {
		return fmt.Errorf("app: confirm email change: logout all: %w", err)
	}
	return nil
}

// SuspendAccount revokes all of the user's credentials and then suspends the
// account. Credentials go first so a failed revocation leaves the account
// active and the call retryable; suspending an already-suspended account is
// idempotent (it revokes again and returns nil). Returns user.ErrInvalidTransition
// for a pending account and user.ErrNotFound for a missing or deleted one.
//
// With Config.ProtectLastAdmin, suspending the last active admin returns
// ErrLastAdmin (best-effort, see Config.ProtectLastAdmin).
func (a *Service) SuspendAccount(ctx context.Context, userID string) error {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: suspend account: %w", err)
	}
	switch u.Status {
	case user.StatusSuspended:
		if err := a.revokeAllCredentials(ctx, userID); err != nil {
			return fmt.Errorf("app: suspend account: logout all: %w", err)
		}
		return nil
	case user.StatusActive:
	case user.StatusPending, user.StatusDeleted:
		return fmt.Errorf("app: suspend account: %w: %s → %s",
			user.ErrInvalidTransition, u.Status, user.StatusSuspended)
	}
	if err := a.guardLastActiveAdmin(ctx, u); err != nil {
		return fmt.Errorf("app: suspend account: %w", err)
	}
	err = a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.revokeAllCredentials(ctx, userID); err != nil {
			return fmt.Errorf("logout all: %w", err)
		}
		if err := a.users.Suspend(ctx, userID); err != nil {
			return fmt.Errorf("suspend: %w", err)
		}

		return a.appendEvent(ctx, EventUserSuspended, userID, eventPayload{UserID: userID})
	})
	if err != nil {
		return fmt.Errorf("app: suspend account: %w", err)
	}
	a.fireAfterSuspend(ctx, SuspendEvent{UserID: userID, Email: u.Email.String()})

	return nil
}

// fireAfterSuspend runs the After suspend hooks for a suspension that landed.
func (a *Service) fireAfterSuspend(ctx context.Context, ev SuspendEvent) {
	runAfter(ctx, a.logger(), "suspend", a.cfg.hooks.afterSuspend, ev)
}

// SuspendAccountFor is SuspendAccount with a reason, an optional end and the
// actor, kept on the account (user.User.Suspension). It revokes every credential
// first, as SuspendAccount does, and applies the same last-admin guard. Calling
// it on an account that is already suspended replaces the details, to extend the
// suspension or change its reason. It returns user.ErrInvalidSuspension for an
// Until that is not in the future or text over the bounds, user.ErrInvalidTransition
// for a pending account, user.ErrNotFound for a missing or deleted one, and
// auth.ErrUnsupported when the configured Accounts cannot record the details.
func (a *Service) SuspendAccountFor(ctx context.Context, userID string, opts SuspendOptions) error {
	manager, ok := a.users.(user.SuspensionManager)
	if !ok {
		return auth.ErrUnsupported
	}
	details := user.Suspension{Reason: opts.Reason, By: opts.By}
	if !opts.Until.IsZero() {
		details.Until = &opts.Until
	}
	if err := details.Validate(time.Now()); err != nil {
		return fmt.Errorf("app: suspend account: %w", err)
	}
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("app: suspend account: %w", err)
	}
	replaced := u.Status == user.StatusSuspended
	switch u.Status {
	case user.StatusActive:
		if err := a.guardLastActiveAdmin(ctx, u); err != nil {
			return fmt.Errorf("app: suspend account: %w", err)
		}
	case user.StatusSuspended:
	case user.StatusPending, user.StatusDeleted:
		return fmt.Errorf("app: suspend account: %w: %s → %s",
			user.ErrInvalidTransition, u.Status, user.StatusSuspended)
	}
	err = a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.revokeAllCredentials(ctx, userID); err != nil {
			return fmt.Errorf("logout all: %w", err)
		}
		if err := manager.SuspendWith(ctx, userID, details); err != nil {
			return fmt.Errorf("suspend with details: %w", err)
		}

		return a.appendEvent(ctx, EventUserSuspended, userID, eventPayload{
			UserID: userID, By: details.By, Until: details.Until,
		})
	})
	if err != nil {
		return fmt.Errorf("app: suspend account: %w", err)
	}
	a.fireAfterSuspend(ctx, SuspendEvent{
		UserID: userID, Email: u.Email.String(),
		Reason: details.Reason, By: details.By, Until: details.Until, Replaced: replaced,
	})

	return nil
}

// ReactivateAccount lifts a suspension — the user may log in again immediately.
func (a *Service) ReactivateAccount(ctx context.Context, userID string) error {
	err := a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.users.Reactivate(ctx, userID); err != nil {
			return fmt.Errorf("reactivate: %w", err)
		}

		return a.appendEvent(ctx, EventUserReactivated, userID, eventPayload{UserID: userID})
	})
	if err != nil {
		return fmt.Errorf("app: reactivate account: %w", err)
	}

	return nil
}

// ReactivateExpired lifts every suspension whose end has passed and returns how
// many accounts it reactivated: the backstop for the accounts nobody signs in
// to, which the login and refresh lookups only settle when their owner comes
// back. It returns auth.ErrUnsupported when the configured Accounts cannot
// sweep. Run it from a scheduled job; the library does not start one.
func (a *Service) ReactivateExpired(ctx context.Context) (int, error) {
	sweeper, ok := a.users.(user.SuspensionSweeper)
	if !ok {
		return 0, auth.ErrUnsupported
	}
	lifted, err := sweeper.ReactivateExpired(ctx, time.Now())
	if err != nil {
		if errors.Is(err, user.ErrUnsupported) {
			return 0, auth.ErrUnsupported
		}
		return 0, fmt.Errorf("app: reactivate expired suspensions: %w", err)
	}
	return lifted, nil
}

// DeleteAccountFresh revokes every credential and soft-deletes the account,
// authorizing the action with the access token's auth_time instead of a
// password. It reports auth.ErrStaleSession when the last authentication is
// older than Config.FreshAgeDeleteAccount. The last-admin guard and the revocation
// order are unchanged.
func (a *Service) DeleteAccountFresh(ctx context.Context, claims auth.Claims) error {
	if err := auth.RequireFresh(claims, a.cfg.FreshAgeDeleteAccount); err != nil {
		return fmt.Errorf("app: delete account: %w", err)
	}
	u, err := a.users.GetByID(ctx, claims.UserID)
	if err != nil {
		return fmt.Errorf("app: delete account: get user: %w", err)
	}

	return a.eraseAccount(ctx, u, "app: delete account", false)
}

// eraseAccount revokes every credential of u and then soft-deletes it, after
// the last-admin guard. op prefixes error messages.
func (a *Service) eraseAccount(ctx context.Context, u user.User, op string, byAdmin bool) error {
	if err := runBefore(ctx, op, a.cfg.hooks.beforeDeleteAccount,
		DeleteAccountInput{UserID: u.ID, Email: u.Email.String(), ByAdmin: byAdmin}); err != nil {
		return err
	}
	if err := a.guardLastActiveAdmin(ctx, u); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	err := a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.revokeAllCredentials(ctx, u.ID); err != nil {
			return fmt.Errorf("%s: logout all: %w", op, err)
		}
		if err := a.removeLinkedAccounts(ctx, u.ID); err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
		if err := a.users.Delete(ctx, u.ID); err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}

		return a.appendEvent(ctx, EventUserDeleted, u.ID, eventPayload{UserID: u.ID, ByAdmin: byAdmin})
	})
	if err != nil {
		return err
	}
	runAfter(ctx, a.logger(), "delete account", a.cfg.hooks.afterDeleteAccount,
		DeleteAccountEvent{UserID: u.ID, Email: u.Email.String(), ByAdmin: byAdmin})
	return nil
}
