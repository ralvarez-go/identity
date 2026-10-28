package identity

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
)

// WithPasswordPolicy adds extra checks on a new password, after the length
// rules: auth/hibp refuses passwords found in data breaches, auth/denylist the
// application's own list. Several are run in order and the first error wins
// (auth.ErrPasswordBreached, auth.ErrPasswordDenied). They apply wherever a
// password is set: Register, ResetPassword, ChangePassword, CreateUser and
// EnsureAdmin; never on login, so an existing password keeps working. Nil
// policies are ignored, and with none the length rules are all there is.
func WithPasswordPolicy(policies ...auth.PasswordPolicy) Option {
	return func(c *Config) {
		for _, p := range policies {
			if p != nil {
				c.passwordPolicy = append(c.passwordPolicy, p)
			}
		}
	}
}

// checkNewPassword applies the length rules and then the configured policies to
// a password about to be set.
func (a *Service) checkNewPassword(ctx context.Context, plain string) error {
	if err := a.authn.ValidatePasswordPolicy(plain); err != nil {
		return fmt.Errorf("password policy: %w", err)
	}
	if err := a.cfg.passwordPolicy.CheckPassword(ctx, plain); err != nil {
		return fmt.Errorf("password policy: %w", err)
	}

	return nil
}
