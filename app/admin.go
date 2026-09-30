package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/ralvarezdev/identity/auth"
	"github.com/ralvarezdev/identity/user"
)

// defaultAdminRoleName is the human-readable name used when EnsureAdmin has to
// create the admin role because it was not pre-seeded.
const defaultAdminRoleName = "Administrator"

// EnsureAdmin is an idempotent bootstrap operation: it creates an admin user
// with emailAddr + password and assigns the admin role (cfg.AdminRole) on
// first boot. When the email already exists, the password is left alone but the
// admin role is still created if missing and assigned if not yet held (and a
// still-pending account is marked verified), so a boot that crashed half-way is
// repaired by the next one. Calling it repeatedly is a no-op once everything is
// in place.
//
// Intended for use in a startup routine or a one-off CLI command; not for
// the request path.
func (a *App) EnsureAdmin(ctx context.Context, emailAddr, password string) error {
	u, err := a.users.GetByEmail(ctx, emailAddr)
	if err == nil {
		return a.repairAdmin(ctx, u)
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

	created, createErr := a.users.Create(ctx, em, hash, "Admin")
	if createErr != nil {
		return fmt.Errorf("app: ensure admin: create user: %w", createErr)
	}

	// Bypass email verification: directly mark the admin account as active.
	if verifyErr := a.users.MarkVerified(ctx, created.ID); verifyErr != nil {
		return fmt.Errorf("app: ensure admin: mark verified: %w", verifyErr)
	}

	if err := a.grantAdminRole(ctx, created.ID); err != nil {
		return fmt.Errorf("app: ensure admin: %w", err)
	}
	return nil
}

// repairAdmin completes the bootstrap for an account that already exists.
func (a *App) repairAdmin(ctx context.Context, u user.User) error {
	if u.Status == user.StatusPending {
		if err := a.users.MarkVerified(ctx, u.ID); err != nil {
			return fmt.Errorf("app: ensure admin: mark verified: %w", err)
		}
	}
	if err := a.grantAdminRole(ctx, u.ID); err != nil {
		return fmt.Errorf("app: ensure admin: %w", err)
	}
	return nil
}

// grantAdminRole creates the admin role when absent and assigns it to userID
// unless the user already holds it, then drops the user's cached permissions.
func (a *App) grantAdminRole(ctx context.Context, userID string) error {
	role, err := a.ensureRole(ctx, string(a.cfg.AdminRole), defaultAdminRoleName, nil)
	if err != nil {
		return fmt.Errorf("resolve role: %w", err)
	}
	held, err := a.uroles.ListRolesForUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("list roles: %w", err)
	}
	for _, r := range held {
		if r.ID == role.ID {
			return nil
		}
	}
	if err := a.uroles.AssignRoleToUser(ctx, userID, role.ID, userID); err != nil {
		return fmt.Errorf("assign role: %w", err)
	}
	if err := a.authn.InvalidatePermCache(ctx, userID); err != nil {
		return fmt.Errorf("invalidate cache: %w", err)
	}
	return nil
}

// ensureRole returns the role identified by code, creating it on first use when
// it does not yet exist. This makes EnsureAdmin and EnsureRole self-sufficient:
// they no longer require the role to be pre-seeded, and work for custom codes.
// A concurrent creation race resolves to the winning row via a re-fetch.
func (a *App) ensureRole(ctx context.Context, code, name string, description *string) (auth.Role, error) {
	role, err := a.roles.GetRoleByCode(ctx, code)
	if err == nil {
		return role, nil
	}
	if !errors.Is(err, auth.ErrRoleNotFound) {
		return auth.Role{}, fmt.Errorf("app: ensure role: get by code: %w", err)
	}

	id, idErr := uuid.NewV7()
	if idErr != nil {
		return auth.Role{}, fmt.Errorf("app: ensure role: generate id: %w", idErr)
	}

	role, err = a.roles.CreateRole(ctx, auth.Role{ID: id.String(), Code: code, Name: name, Description: description})
	if errors.Is(err, auth.ErrRoleCodeTaken) {
		// Lost a creation race; the role now exists — fetch it.
		role, err := a.roles.GetRoleByCode(ctx, code)
		if err != nil {
			return auth.Role{}, fmt.Errorf("app: ensure role: get after race: %w", err)
		}
		return role, nil
	}
	if err != nil {
		return auth.Role{}, fmt.Errorf("app: ensure role: create: %w", err)
	}
	return role, nil
}
