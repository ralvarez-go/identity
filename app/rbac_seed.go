package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/ralvarezdev/identity/auth"
)

// PermissionDef declares a permission to seed: its unique code and an optional
// human-readable description.
type PermissionDef struct {
	Code        string
	Description string
}

// EnsurePermissions idempotently creates each permission in defs that does not
// already exist, matched by code. It lets a consuming application declare its
// RBAC permission catalog through this API instead of inserting into identity's
// tables directly. Safe to call on every boot.
func (a *App) EnsurePermissions(ctx context.Context, defs []PermissionDef) error {
	for _, d := range defs {
		if _, err := a.ensurePermission(ctx, d.Code, d.Description); err != nil {
			return fmt.Errorf("app: ensure permissions: %q: %w", d.Code, err)
		}
	}
	return nil
}

// EnsureRole idempotently creates the role identified by code (when missing) and
// grants it every permission in permissionCodes. The permissions must already
// exist — seed them first with EnsurePermissions. Re-running is a no-op because
// role creation and permission grants are both idempotent. Returns the resolved
// role.
func (a *App) EnsureRole(
	ctx context.Context,
	code, name string,
	description *string,
	permissionCodes ...string,
) (auth.Role, error) {
	role, err := a.ensureRole(ctx, code, name, description)
	if err != nil {
		return auth.Role{}, fmt.Errorf("app: ensure role %q: %w", code, err)
	}

	for _, permCode := range permissionCodes {
		perm, err := a.perms.GetPermissionByCode(ctx, permCode)
		if err != nil {
			return auth.Role{}, fmt.Errorf("app: ensure role %q: permission %q: %w", code, permCode, err)
		}
		if err := a.perms.SetRolePermission(ctx, role.ID, perm.ID); err != nil {
			return auth.Role{}, fmt.Errorf("app: ensure role %q: grant %q: %w", code, permCode, err)
		}
	}
	return role, nil
}

// ensurePermission returns the permission identified by code, creating it on
// first use. A concurrent creation race resolves to the winning row.
func (a *App) ensurePermission(ctx context.Context, code, description string) (auth.Permission, error) {
	perm, err := a.perms.GetPermissionByCode(ctx, code)
	if err == nil {
		return perm, nil
	}
	if !errors.Is(err, auth.ErrPermissionNotFound) {
		return auth.Permission{}, fmt.Errorf("app: ensure permission: get by code: %w", err)
	}

	id, idErr := uuid.NewV7()
	if idErr != nil {
		return auth.Permission{}, fmt.Errorf("app: ensure permission: generate id: %w", idErr)
	}

	var desc *string
	if description != "" {
		desc = &description
	}

	perm, err = a.perms.CreatePermission(ctx, auth.Permission{ID: id.String(), Code: code, Description: desc})
	if errors.Is(err, auth.ErrPermissionCodeTaken) {
		// Lost a creation race; the permission now exists — fetch it.
		perm, err := a.perms.GetPermissionByCode(ctx, code)
		if err != nil {
			return auth.Permission{}, fmt.Errorf("app: ensure permission: get after race: %w", err)
		}
		return perm, nil
	}
	if err != nil {
		return auth.Permission{}, fmt.Errorf("app: ensure permission: create: %w", err)
	}
	return perm, nil
}
