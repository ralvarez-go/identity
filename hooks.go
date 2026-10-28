package identity

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// Before is a hook that runs before a use case does anything. Returning an
// error aborts the use case with that error (wrapped, so errors.Is and
// errors.As still match it) and nothing is changed. Hooks for one use case run
// in registration order and the first error stops the chain.
type Before[T any] func(ctx context.Context, in T) error

// After is a hook that runs once a use case has made its state change. It
// cannot fail the use case: the change is already done, so a panic is
// recovered and logged, and there is no error to return. Hooks run
// synchronously in registration order, on the caller's context; hand slow
// work (a webhook, a CRM call) to your own goroutine or queue.
type After[T any] func(ctx context.Context, ev T)

// RegisterInput is what a Before hook sees for Register. The password is
// deliberately not included.
type RegisterInput struct {
	Email string
	Name  string
}

// RegisterEvent is what an After hook sees for Register. It fires when the
// account was created, whether or not the verification mail then went out. It
// does not fire when the address was already registered: Register answers
// that case with the same success as a new account, and no account was
// created.
type RegisterEvent struct {
	UserID string
	Email  string
	Name   string
}

// LoginInput is what a Before hook sees for Login: the credentials are not
// included, and the hook runs before the attempt is counted.
type LoginInput struct {
	Email  string
	Device auth.DeviceInfo
}

// LoginEvent is what an After hook sees once a user is signed in. It fires
// from Login when no second factor is needed, from CompleteTwoFA when the
// second factor succeeds (TwoFA is true there), and from every finished passkey
// sign-in (FinishWebAuthnLogin, FinishWebAuthnLoginFor and
// FinishDiscoverableWebAuthnLogin). A Login that returns NeedsTwoFA has not
// signed anyone in and fires nothing. Tokens are not included.
type LoginEvent struct {
	UserID string
	Email  string
	Device auth.DeviceInfo
	TwoFA  bool
}

// ResetPasswordEvent is what an After hook sees for ResetPassword. It fires
// once the new password is stored, before the other sessions are revoked, so
// it also fires when that revocation fails and ResetPassword returns an error.
// ResetPassword has no Before hook: the user is unknown until the one-time
// token is consumed, and a veto after that would burn the token.
type ResetPasswordEvent struct {
	UserID string
}

// DeleteAccountInput is what a Before hook sees for DeleteAccount,
// DeleteAccountFresh and AdminDeleteUser. It runs before anything is revoked
// or deleted, so a veto leaves the account intact.
type DeleteAccountInput struct {
	UserID string
	Email  string
	// ByAdmin is true for AdminDeleteUser.
	ByAdmin bool
}

// DeleteAccountEvent is what an After hook sees once the account is deleted.
// The email is the one the account had: the stored copy is scrubbed.
type DeleteAccountEvent struct {
	UserID  string
	Email   string
	ByAdmin bool
}

// ImpersonateInput is what a Before hook sees for Impersonate. It runs after
// the built-in checks (not oneself, not an administrator, an active target) and
// before the token is issued, so a veto, which should return an error matching
// auth.ErrImpersonationDenied, leaves nothing behind. Use it for your own policy:
// a support role, a ticket id in the reason, a customer who opted out.
type ImpersonateInput struct {
	ActorID  string
	TargetID string
	Reason   string
}

// ImpersonateEvent is what an After hook sees once an impersonation token is
// issued: the place to write the audit record. The token itself is not included.
type ImpersonateEvent struct {
	ExpiresAt time.Time
	ActorID   string
	TargetID  string
	TokenID   string
	Reason    string
}

// EndImpersonationEvent is what an After hook sees when EndImpersonation revokes
// an impersonation token, the closing half of the audit record.
type EndImpersonationEvent struct {
	ActorID  string
	TargetID string
	TokenID  string
}

// SuspendEvent is what an After hook sees for SuspendAccount and
// SuspendAccountFor, once the credentials are revoked and the suspension is
// stored. Reason, By and Until are empty for SuspendAccount, which records no
// details; Replaced distinguishes a fresh suspension from the details of an
// already suspended account being replaced (an extension or a new reason).
type SuspendEvent struct {
	// Until is the end the suspension was recorded with; nil is open-ended.
	Until    *time.Time
	UserID   string
	Email    string
	Reason   string
	By       string
	Replaced bool
}

// hooks holds what the With... options registered. It lives in Config so New
// can apply options before wiring; only options write to it.
type hooks struct {
	beforeRegister      []Before[RegisterInput]
	afterRegister       []After[RegisterEvent]
	beforeLogin         []Before[LoginInput]
	afterLogin          []After[LoginEvent]
	afterResetPassword  []After[ResetPasswordEvent]
	beforeDeleteAccount []Before[DeleteAccountInput]
	afterDeleteAccount  []After[DeleteAccountEvent]
	afterSuspend        []After[SuspendEvent]

	beforeImpersonate []Before[ImpersonateInput]
	afterImpersonate  []After[ImpersonateEvent]
	afterEndImperson  []After[EndImpersonationEvent]
}

// WithBeforeRegister registers a hook that runs first in Register. A nil hook
// is ignored.
func WithBeforeRegister(fn Before[RegisterInput]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.beforeRegister = append(c.hooks.beforeRegister, fn)
		}
	}
}

// WithAfterRegister registers a hook that runs when Register creates an
// account. A nil hook is ignored.
func WithAfterRegister(fn After[RegisterEvent]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.afterRegister = append(c.hooks.afterRegister, fn)
		}
	}
}

// WithBeforeLogin registers a hook that runs first in Login. A nil hook is
// ignored.
func WithBeforeLogin(fn Before[LoginInput]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.beforeLogin = append(c.hooks.beforeLogin, fn)
		}
	}
}

// WithAfterLogin registers a hook that runs when a user is signed in. A nil
// hook is ignored.
func WithAfterLogin(fn After[LoginEvent]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.afterLogin = append(c.hooks.afterLogin, fn)
		}
	}
}

// WithAfterResetPassword registers a hook that runs once ResetPassword has
// stored the new password. A nil hook is ignored.
func WithAfterResetPassword(fn After[ResetPasswordEvent]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.afterResetPassword = append(c.hooks.afterResetPassword, fn)
		}
	}
}

// WithBeforeDeleteAccount registers a hook that runs before an account is
// deleted by DeleteAccount, DeleteAccountFresh or AdminDeleteUser. A nil hook
// is ignored.
func WithBeforeDeleteAccount(fn Before[DeleteAccountInput]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.beforeDeleteAccount = append(c.hooks.beforeDeleteAccount, fn)
		}
	}
}

// WithAfterDeleteAccount registers a hook that runs once an account is
// deleted. A nil hook is ignored.
func WithAfterDeleteAccount(fn After[DeleteAccountEvent]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.afterDeleteAccount = append(c.hooks.afterDeleteAccount, fn)
		}
	}
}

// WithAfterSuspend registers a hook that runs once an account is suspended
// (SuspendAccount) or its suspension details are replaced (SuspendAccountFor),
// after its credentials are revoked and the change is stored. A nil hook is
// ignored.
func WithAfterSuspend(fn After[SuspendEvent]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.afterSuspend = append(c.hooks.afterSuspend, fn)
		}
	}
}

// WithBeforeImpersonate registers a hook that runs before an impersonation
// token is issued. A nil hook is ignored.
func WithBeforeImpersonate(fn Before[ImpersonateInput]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.beforeImpersonate = append(c.hooks.beforeImpersonate, fn)
		}
	}
}

// WithAfterImpersonate registers a hook that runs once an impersonation token
// is issued. A nil hook is ignored.
func WithAfterImpersonate(fn After[ImpersonateEvent]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.afterImpersonate = append(c.hooks.afterImpersonate, fn)
		}
	}
}

// WithAfterEndImpersonation registers a hook that runs once EndImpersonation has
// revoked the token. A nil hook is ignored.
func WithAfterEndImpersonation(fn After[EndImpersonationEvent]) Option {
	return func(c *Config) {
		if fn != nil {
			c.hooks.afterEndImperson = append(c.hooks.afterEndImperson, fn)
		}
	}
}

// runBefore runs hs in order and returns the first error, wrapped with op.
func runBefore[T any](ctx context.Context, op string, hs []Before[T], in T) error {
	for _, h := range hs {
		if err := h(ctx, in); err != nil {
			return fmt.Errorf("%s: hook: %w", op, err)
		}
	}
	return nil
}

// runAfter runs hs in order. A panic in one hook is logged and does not stop
// the rest or fail the use case.
func runAfter[T any](ctx context.Context, log *slog.Logger, op string, hs []After[T], ev T) {
	for _, h := range hs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.ErrorContext(ctx, "identity: after hook panicked",
						slog.String("op", op), slog.Any("panic", r))
				}
			}()
			h(ctx, ev)
		}()
	}
}
