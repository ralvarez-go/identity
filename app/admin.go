package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/identity/auth"
	"github.com/ralvarezdev/identity/user"
)

// EnsureAdmin is an idempotent bootstrap operation: it creates an admin user
// with emailAddr + password and assigns the admin role (cfg.AdminRole) on
// first boot. Subsequent calls are no-ops when the email already exists.
//
// Intended for use in a startup routine or a one-off CLI command; not for
// the request path.
func (a *App) EnsureAdmin(ctx context.Context, emailAddr, password string) error {
	_, err := a.users.GetByEmail(ctx, emailAddr)
	if err == nil {
		return nil // admin already exists
	}
	if !errors.Is(err, user.ErrNotFound) {
		return fmt.Errorf("app: ensure admin: look up user: %w", err)
	}

	if policyErr := a.authn.ValidatePasswordPolicy(password); policyErr != nil {
		return fmt.Errorf("app: ensure admin: password policy: %w", policyErr)
	}

	hash, hashErr := a.authn.HashPassword(password)
	if hashErr != nil {
		return fmt.Errorf("app: ensure admin: hash password: %w", hashErr)
	}

	em, emailErr := user.NewEmail(emailAddr)
	if emailErr != nil {
		return fmt.Errorf("app: ensure admin: invalid email: %w", emailErr)
	}

	u, createErr := a.users.Create(ctx, em, hash, "Admin")
	if createErr != nil {
		return fmt.Errorf("app: ensure admin: create user: %w", createErr)
	}

	// Bypass email verification: directly mark the admin account as active.
	if verifyErr := a.users.MarkVerified(ctx, u.ID); verifyErr != nil {
		return fmt.Errorf("app: ensure admin: mark verified: %w", verifyErr)
	}

	role, err := a.roles.GetRoleByCode(ctx, a.cfg.AdminRole)
	if err != nil {
		if errors.Is(err, auth.ErrRoleNotFound) {
			return fmt.Errorf("app: ensure admin: role %q not found — seed roles first", a.cfg.AdminRole)
		}
		return fmt.Errorf("app: ensure admin: get role: %w", err)
	}

	if err := a.uroles.AssignRoleToUser(ctx, u.ID, role.ID, u.ID); err != nil {
		return fmt.Errorf("app: ensure admin: assign role: %w", err)
	}

	return nil
}
