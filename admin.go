package identity

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/org"
	"go.ralvarez.dev/identity/v3/scope"
	"go.ralvarez.dev/identity/v3/user"
)

// defaultAdminRoleName is the human-readable name used when EnsureAdmin has to
// create the admin role because it was not pre-seeded.
const defaultAdminRoleName = "Administrator"

// ErrAdminPasswordMismatch is returned by EnsureAdmin when an account with the
// admin address already exists but password does not match its credential.
// EnsureAdmin then changes nothing: it will not verify the account or grant it
// the admin role on the word of a caller who cannot prove they own it.
var ErrAdminPasswordMismatch = errors.New("app: ensure admin: existing account does not match the password")

// ErrAdminAccountInactive is returned by EnsureAdmin when the account with the
// admin address is suspended. EnsureAdmin never reactivates or promotes it.
var ErrAdminAccountInactive = errors.New("app: ensure admin: existing account is not usable")

// RootSeeder seeds the root tenant: its pool and its protected administration application. It is
// satisfied by org.Service.
type RootSeeder interface {
	EnsureRoot(ctx context.Context) (org.Root, error)
}

// EnsureAdmin is an idempotent bootstrap operation: it creates an admin user
// with emailAddr + password and assigns the admin role (cfg.AdminRole) on
// first boot.
//
// When the email already exists and the account is verified and already holds
// the admin role, nothing needs repair and nil is returned without checking the
// password (so a password the admin has since changed never fails a reboot; a
// suspended holder is left suspended). Only when a repair is needed (the
// account is pending, or the admin role is missing or unassigned) must password
// match the stored credential: then a pending account is marked verified and
// the role is created if missing and assigned. Otherwise nothing is changed and
// the error wraps ErrAdminPasswordMismatch (wrong password, e.g. an address
// pre-registered by someone else) or ErrAdminAccountInactive (suspended account
// that needs repair; it is never reactivated). A deleted account no longer owns
// its address, so a fresh admin is created. An admin role removed by an
// operator is re-granted on the next call only when the password matches.
// Calling it repeatedly is a no-op once everything is in place.
//
// Call it before serving traffic (startup routine or one-off CLI command),
// never on the request path; it is not safe against a concurrent Register of
// the same address.
func (a *Service) EnsureAdmin(ctx context.Context, emailAddr, password string) error {
	u, err := a.users.GetByEmail(ctx, emailAddr)
	if err == nil {
		return a.repairAdmin(ctx, u, password)
	}
	if !errors.Is(err, user.ErrNotFound) {
		return fmt.Errorf("app: ensure admin: look up user: %w", err)
	}

	if policyErr := a.checkNewPassword(ctx, password, emailAddr, "Admin"); policyErr != nil {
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

	var created user.User
	err = a.withinTx(ctx, func(ctx context.Context) error {
		account, createErr := a.users.Create(ctx, em, hash, "Admin")
		if createErr != nil {
			return fmt.Errorf("create user: %w", createErr)
		}
		created = account
		// Bypass email verification: directly mark the admin account as active.
		if verifyErr := a.users.MarkVerified(ctx, created.ID); verifyErr != nil {
			return fmt.Errorf("mark verified: %w", verifyErr)
		}

		return a.appendEvent(ctx, EventUserRegistered, created.ID, eventPayload{UserID: created.ID})
	})
	if err != nil {
		return fmt.Errorf("app: ensure admin: %w", err)
	}

	if err := a.grantAdminRole(ctx, created.ID); err != nil {
		return fmt.Errorf("app: ensure admin: %w", err)
	}
	return nil
}

// repairAdmin completes the bootstrap for an account that already exists,
// after proving the caller owns it with password.
func (a *Service) repairAdmin(ctx context.Context, u user.User, password string) error {
	done, err := a.adminComplete(ctx, u)
	if err != nil {
		return fmt.Errorf("app: ensure admin: %w", err)
	}
	if done {
		return nil // nothing to repair, so nothing to prove
	}
	if u.Status == user.StatusSuspended || u.Status == user.StatusDeleted {
		return fmt.Errorf("%w: status %s", ErrAdminAccountInactive, u.Status)
	}
	if err := a.authn.VerifyPassword(password, u.PasswordHash); err != nil {
		return ErrAdminPasswordMismatch
	}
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

// adminComplete reports whether u needs no repair: it is not pending and
// already holds the admin role (a suspended holder counts as complete).
func (a *Service) adminComplete(ctx context.Context, u user.User) (bool, error) {
	if u.Status == user.StatusPending {
		return false, nil
	}
	role, err := a.roles.GetRoleByCode(ctx, string(a.cfg.AdminRole))
	if errors.Is(err, auth.ErrRoleNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("resolve role: %w", err)
	}
	return a.userHoldsRole(ctx, u.ID, role.ID)
}

// grantAdminRole creates the admin role when absent and assigns it to userID
// unless the user already holds it, then drops the user's cached permissions.
func (a *Service) grantAdminRole(ctx context.Context, userID string) error {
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
func (a *Service) ensureRole(ctx context.Context, code, name string, description *string) (auth.Role, error) {
	role, err := a.roles.GetRoleByCode(ctx, code)
	if err == nil {
		return role, nil
	}
	if !errors.Is(err, auth.ErrRoleNotFound) {
		return auth.Role{}, fmt.Errorf("app: ensure role: get by code: %w", err)
	}

	id := uuid.NewV7()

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

// EnsureRootAdmin is the shared bootstrap of a deployment (ADR 0009): it seeds the root tenant
// through seeder, then runs EnsureAdmin in the root pool and the root application, so the first
// operator is born where the operators live and not in whatever pool the caller's context names.
// It is idempotent, and EnsureAdmin's rules for an existing account apply unchanged.
func (a *Service) EnsureRootAdmin(
	ctx context.Context, seeder RootSeeder, emailAddr, password string,
) (org.Root, error) {
	root, err := seeder.EnsureRoot(ctx)
	if err != nil {
		return org.Root{}, fmt.Errorf("app: ensure root admin: %w", err)
	}
	rootCtx := scope.WithApplication(
		scope.WithPool(scope.WithTenant(ctx, org.RootTenantID), root.Pool.ID), root.App.ID, root.App.Code,
	)
	if err := a.EnsureAdmin(rootCtx, emailAddr, password); err != nil {
		return org.Root{}, err
	}

	return root, nil
}
