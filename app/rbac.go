package app

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/ralvarezdev/identity/auth"
)

// CreateRole creates a new role with the given code, name, and optional
// description. Returns auth.ErrRoleCodeTaken when code is already in use.
func (a *App) CreateRole(ctx context.Context, code, name string, description *string) (auth.Role, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return auth.Role{}, fmt.Errorf("app: create role: generate id: %w", err)
	}
	return a.roles.CreateRole(ctx, auth.Role{
		ID:          id.String(),
		Code:        code,
		Name:        name,
		Description: description,
	})
}

// UpdateRole updates a role's code, name, and description.
// Returns auth.ErrRoleNotFound when the role does not exist.
// Returns auth.ErrRoleCodeTaken when the new code conflicts.
func (a *App) UpdateRole(ctx context.Context, role auth.Role) (auth.Role, error) {
	return a.roles.UpdateRole(ctx, role)
}

// DeleteRole soft-deletes a role. deletedBy is the admin user ID for audit.
func (a *App) DeleteRole(ctx context.Context, id, deletedBy string) error {
	return a.roles.DeleteRole(ctx, id, deletedBy)
}

// GetRole retrieves a role by ID.
func (a *App) GetRole(ctx context.Context, id string) (auth.Role, error) {
	return a.roles.GetRoleByID(ctx, id)
}

// GetRoleByCode retrieves a role by its human-readable code.
func (a *App) GetRoleByCode(ctx context.Context, code string) (auth.Role, error) {
	return a.roles.GetRoleByCode(ctx, code)
}

// ListRoles returns all non-deleted roles.
func (a *App) ListRoles(ctx context.Context) ([]auth.Role, error) {
	return a.roles.ListRoles(ctx)
}

// AssignRoleToUser grants roleID to userID and invalidates the user's
// permission cache so the new permissions take effect immediately.
func (a *App) AssignRoleToUser(ctx context.Context, userID, roleID, grantedBy string) error {
	if err := a.uroles.AssignRoleToUser(ctx, userID, roleID, grantedBy); err != nil {
		return err
	}
	return a.authn.InvalidatePermCache(ctx, userID)
}

// RemoveRoleFromUser revokes roleID from userID and invalidates the cache.
func (a *App) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	if err := a.uroles.RemoveRoleFromUser(ctx, userID, roleID); err != nil {
		return err
	}
	return a.authn.InvalidatePermCache(ctx, userID)
}

// ListUserRoles returns all roles currently assigned to userID.
func (a *App) ListUserRoles(ctx context.Context, userID string) ([]auth.Role, error) {
	return a.uroles.ListRolesForUser(ctx, userID)
}

// ListPermissions returns every permission record in the system.
func (a *App) ListPermissions(ctx context.Context) ([]auth.Permission, error) {
	return a.perms.ListPermissions(ctx)
}

// ListRolePermissions returns all permissions assigned to roleID.
func (a *App) ListRolePermissions(ctx context.Context, roleID string) ([]auth.Permission, error) {
	return a.perms.ListPermissionsForRole(ctx, roleID)
}

// SetRolePermission grants permID to roleID. Idempotent (ON CONFLICT DO NOTHING).
// Invalidating the cache for all affected users is not implemented here —
// callers should pair this with a targeted cache invalidation or a full flush.
func (a *App) SetRolePermission(ctx context.Context, roleID, permID string) error {
	return a.perms.SetRolePermission(ctx, roleID, permID)
}

// RemoveRolePermission revokes permID from roleID.
func (a *App) RemoveRolePermission(ctx context.Context, roleID, permID string) error {
	return a.perms.RemoveRolePermission(ctx, roleID, permID)
}
