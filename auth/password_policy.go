package auth

import (
	"context"
	"errors"
)

var (
	// ErrPasswordBreached is returned by a PasswordPolicy when the password is
	// known from a data breach. The password length and format may be fine: the
	// point is that attackers already try it.
	ErrPasswordBreached = errors.New("auth: password found in a data breach")

	// ErrPasswordDenied is returned by a PasswordPolicy when the password is on
	// the application's own list of passwords it will not accept.
	ErrPasswordDenied = errors.New("auth: password not allowed")
)

// PasswordPolicy is an optional extra check on a new password, run after the
// length rules of Authenticator.ValidatePasswordPolicy. It takes a context
// because a check may call a service (auth/hibp). It reports ErrPasswordBreached
// or ErrPasswordDenied for a password it refuses; an adapter that cannot reach
// its source decides for itself whether that lets the password through.
//
// It is applied wherever identity sets a password: registration, password
// reset, password change and the administrator's user creation. It is never run
// on login.
type PasswordPolicy interface {
	// CheckPassword returns nil when plain is acceptable.
	CheckPassword(ctx context.Context, plain string) error
}

// PasswordPolicies runs several policies in order and returns the first error.
type PasswordPolicies []PasswordPolicy

// CheckPassword implements PasswordPolicy.
func (ps PasswordPolicies) CheckPassword(ctx context.Context, plain string) error {
	for _, p := range ps {
		if p == nil {
			continue
		}
		if err := p.CheckPassword(ctx, plain); err != nil {
			return err //nolint:wrapcheck // the policy's own sentinel, matched by errors.Is
		}
	}

	return nil
}
