package identity

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/user"
)

// ErrLastAdmin is returned, when Config.ProtectLastAdmin is set, by the role
// operations that would leave the admin role without a member.
var ErrLastAdmin = errors.New("app: would remove the last admin")

// CreateRole creates a new role with the given code, name, and optional
// description. Returns auth.ErrRoleCodeTaken when code is already in use.
func (a *Service) CreateRole(ctx context.Context, code, name string, description *string) (auth.Role, error) {
	id := uuid.NewV7()
	role, err := a.roles.CreateRole(ctx, auth.Role{
		ID:          id.String(),
		Code:        code,
		Name:        name,
		Description: description,
	})
	if err != nil {
		return auth.Role{}, fmt.Errorf("app: create role: %w", err)
	}
	return role, nil
}

// UpdateRole updates a role's code, name, and description.
// Returns auth.ErrRoleNotFound when the role does not exist.
// Returns auth.ErrRoleCodeTaken when the new code conflicts.
func (a *Service) UpdateRole(ctx context.Context, role auth.Role) (auth.Role, error) {
	updated, err := a.roles.UpdateRole(ctx, role)
	if err != nil {
		return auth.Role{}, fmt.Errorf("app: update role: %w", err)
	}
	return updated, nil
}

// DeleteRole soft-deletes a role. deletedBy is the admin user ID for audit.
//
// With Config.ProtectLastAdmin, deleting the admin role while it still has
// members returns ErrLastAdmin.
func (a *Service) DeleteRole(ctx context.Context, id, deletedBy string) error {
	if a.cfg.ProtectLastAdmin {
		if err := a.guardAdminRoleDelete(ctx, id); err != nil {
			return fmt.Errorf("app: delete role: %w", err)
		}
	}
	if err := a.roles.DeleteRole(ctx, id, deletedBy); err != nil {
		return fmt.Errorf("app: delete role: %w", err)
	}
	return nil
}

// GetRole retrieves a role by ID.
func (a *Service) GetRole(ctx context.Context, id string) (auth.Role, error) {
	role, err := a.roles.GetRoleByID(ctx, id)
	if err != nil {
		return auth.Role{}, fmt.Errorf("app: get role: %w", err)
	}
	return role, nil
}

// GetRoleByCode retrieves a role by its human-readable code.
func (a *Service) GetRoleByCode(ctx context.Context, code string) (auth.Role, error) {
	role, err := a.roles.GetRoleByCode(ctx, code)
	if err != nil {
		return auth.Role{}, fmt.Errorf("app: get role by code: %w", err)
	}
	return role, nil
}

// ListRoles returns all non-deleted roles.
func (a *Service) ListRoles(ctx context.Context) ([]auth.Role, error) {
	roles, err := a.roles.ListRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("app: list roles: %w", err)
	}
	return roles, nil
}

// AssignRoleToUser grants roleID to userID and invalidates the user's
// permission cache so the new permissions take effect immediately.
func (a *Service) AssignRoleToUser(ctx context.Context, userID, roleID, grantedBy string) error {
	if err := a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.uroles.AssignRoleToUser(ctx, userID, roleID, grantedBy); err != nil {
			return fmt.Errorf("app: assign role: %w", err)
		}

		return a.appendEvent(ctx, EventRoleUpdated, userID, eventPayload{UserID: userID})
	}); err != nil {
		return err
	}
	if err := a.authn.InvalidatePermCache(ctx, userID); err != nil {
		return fmt.Errorf("app: assign role: invalidate cache: %w", err)
	}
	return nil
}

// RemoveRoleFromUser revokes roleID from userID and invalidates the cache.
// With Config.ProtectLastAdmin, removing the admin role from its only remaining
// member returns ErrLastAdmin.
func (a *Service) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	if a.cfg.ProtectLastAdmin {
		if err := a.guardLastAdmin(ctx, userID, roleID); err != nil {
			return fmt.Errorf("app: remove role: %w", err)
		}
	}
	if err := a.withinTx(ctx, func(ctx context.Context) error {
		if err := a.uroles.RemoveRoleFromUser(ctx, userID, roleID); err != nil {
			return fmt.Errorf("app: remove role: %w", err)
		}

		return a.appendEvent(ctx, EventRoleUpdated, userID, eventPayload{UserID: userID})
	}); err != nil {
		return err
	}
	if err := a.authn.InvalidatePermCache(ctx, userID); err != nil {
		return fmt.Errorf("app: remove role: invalidate cache: %w", err)
	}
	return nil
}

// ListUserRoles returns all roles currently assigned to userID.
func (a *Service) ListUserRoles(ctx context.Context, userID string) ([]auth.Role, error) {
	roles, err := a.uroles.ListRolesForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("app: list user roles: %w", err)
	}
	return roles, nil
}

// ListPermissions returns every permission record in the system.
func (a *Service) ListPermissions(ctx context.Context) ([]auth.Permission, error) {
	perms, err := a.perms.ListPermissions(ctx)
	if err != nil {
		return nil, fmt.Errorf("app: list permissions: %w", err)
	}
	return perms, nil
}

// ListRolePermissions returns all permissions assigned to roleID.
func (a *Service) ListRolePermissions(ctx context.Context, roleID string) ([]auth.Permission, error) {
	perms, err := a.perms.ListPermissionsForRole(ctx, roleID)
	if err != nil {
		return nil, fmt.Errorf("app: list role permissions: %w", err)
	}
	return perms, nil
}

// SetRolePermission grants permID to roleID. Idempotent (ON CONFLICT DO NOTHING).
// Invalidating the cache for all affected users is not implemented here —
// callers should pair this with a targeted cache invalidation or a full flush.
func (a *Service) SetRolePermission(ctx context.Context, roleID, permID string) error {
	if err := a.perms.SetRolePermission(ctx, roleID, permID); err != nil {
		return fmt.Errorf("app: set role permission: %w", err)
	}
	return nil
}

// RemoveRolePermission revokes permID from roleID.
func (a *Service) RemoveRolePermission(ctx context.Context, roleID, permID string) error {
	if err := a.perms.RemoveRolePermission(ctx, roleID, permID); err != nil {
		return fmt.Errorf("app: remove role permission: %w", err)
	}
	return nil
}

// guardLastAdmin returns ErrLastAdmin when roleID is the admin role, userID
// holds it, and nobody else does.
func (a *Service) guardLastAdmin(ctx context.Context, userID, roleID string) error {
	role, err := a.roles.GetRoleByID(ctx, roleID)
	if err != nil {
		return fmt.Errorf("get role: %w", err)
	}
	if role.Code != string(a.cfg.AdminRole) {
		return nil
	}
	holds, err := a.userHoldsRole(ctx, userID, roleID)
	if err != nil || !holds {
		return err
	}
	others, err := a.roleMembersExcluding(ctx, roleID, userID)
	if err != nil {
		return err
	}
	if others == 0 {
		return ErrLastAdmin
	}
	return nil
}

func (a *Service) userHoldsRole(ctx context.Context, userID, roleID string) (bool, error) {
	roles, err := a.uroles.ListRolesForUser(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("list user roles: %w", err)
	}
	for _, r := range roles {
		if r.ID == roleID {
			return true, nil
		}
	}
	return false, nil
}

// guardLastActiveAdmin returns ErrLastAdmin, when Config.ProtectLastAdmin is
// set, if u is an active holder of the admin role and no other active user
// holds it. Inactive (pending/suspended) accounts are not protected and do not
// count as remaining admins. The check is best-effort: another admin may be
// removed between this read and the caller's write.
func (a *Service) guardLastActiveAdmin(ctx context.Context, u user.User) error {
	if !a.cfg.ProtectLastAdmin || u.Status != user.StatusActive {
		return nil
	}
	role, err := a.roles.GetRoleByCode(ctx, string(a.cfg.AdminRole))
	if errors.Is(err, auth.ErrRoleNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get admin role: %w", err)
	}
	holds, err := a.userHoldsRole(ctx, u.ID, role.ID)
	if err != nil || !holds {
		return err
	}
	// A counter gives a cheap "nobody else holds it" answer; when others exist
	// they might all be inactive, so confirm with an active-only scan.
	if counter, ok := a.users.(user.RoleMemberCounter); ok {
		others, err := a.countMembers(ctx, counter, role.ID, u.ID)
		switch {
		case err == nil && others == 0:
			return ErrLastAdmin
		case err != nil && !errors.Is(err, user.ErrUnsupported):
			return err
		}
	}
	active, err := a.scanMembers(ctx, role.ID, u.ID)
	if err != nil {
		return err
	}
	if active == 0 {
		return ErrLastAdmin
	}
	return nil
}

// guardAdminRoleDelete returns ErrLastAdmin when roleID is the admin role and
// still has members.
func (a *Service) guardAdminRoleDelete(ctx context.Context, roleID string) error {
	role, err := a.roles.GetRoleByID(ctx, roleID)
	if err != nil {
		return fmt.Errorf("get role: %w", err)
	}
	if role.Code != string(a.cfg.AdminRole) {
		return nil
	}
	members, err := a.roleMembersExcluding(ctx, roleID, "")
	if err != nil {
		return err
	}
	if members > 0 {
		return ErrLastAdmin
	}
	return nil
}

// roleMembersExcluding counts the users holding roleID other than exclude
// ("" excludes nobody). With a RoleMemberCounter it is one query; otherwise it
// pages through the active users and stops at the first member found.
func (a *Service) roleMembersExcluding(ctx context.Context, roleID, exclude string) (int, error) {
	if counter, ok := a.users.(user.RoleMemberCounter); ok {
		total, err := a.countMembers(ctx, counter, roleID, exclude)
		if err == nil {
			return total, nil
		}
		if !errors.Is(err, user.ErrUnsupported) {
			return 0, err
		}
	}

	return a.scanMembers(ctx, roleID, exclude)
}

// countMembers counts via the store's RoleMemberCounter.
func (a *Service) countMembers(
	ctx context.Context,
	counter user.RoleMemberCounter,
	roleID, exclude string,
) (int, error) {
	total, err := counter.CountUsersWithRole(ctx, roleID)
	if err != nil {
		return 0, fmt.Errorf("count role members: %w", err)
	}
	if exclude == "" {
		return total, nil
	}
	holds, err := a.userHoldsRole(ctx, exclude, roleID)
	if err != nil {
		return 0, err
	}
	if holds {
		total--
	}
	return total, nil
}

// scanMembers reports 1 when some active user other than exclude holds roleID,
// else 0, paging through the user list.
func (a *Service) scanMembers(ctx context.Context, roleID, exclude string) (int, error) {
	var cursor user.Cursor
	for {
		page, err := a.users.List(ctx, MaxUserPageSize, cursor)
		if err != nil {
			return 0, fmt.Errorf("list users: %w", err)
		}
		for _, u := range page {
			if u.ID == exclude || u.Status != user.StatusActive {
				continue
			}
			holds, err := a.userHoldsRole(ctx, u.ID, roleID)
			if err != nil {
				return 0, err
			}
			if holds {
				return 1, nil
			}
		}
		if len(page) < MaxUserPageSize {
			return 0, nil
		}
		last := page[len(page)-1]
		cursor = user.Cursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
}

// OwnsRole reports whether roleID belongs to the application the call is
// scoped to. It answers ErrRoleNotFound (as for an unknown id) otherwise, so
// a caller cannot tell another application's role from none.
func (a *Service) OwnsRole(ctx context.Context, roleID string) error {
	roles, err := a.ListRoles(ctx)
	if err != nil {
		return fmt.Errorf("app: list roles: %w", err)
	}
	for _, r := range roles {
		if r.ID == roleID {
			return nil
		}
	}
	return auth.ErrRoleNotFound
}

// OwnsPermission is OwnsRole for a permission id.
func (a *Service) OwnsPermission(ctx context.Context, permissionID string) error {
	perms, err := a.ListPermissions(ctx)
	if err != nil {
		return fmt.Errorf("app: list permissions: %w", err)
	}
	for _, p := range perms {
		if p.ID == permissionID {
			return nil
		}
	}
	return auth.ErrPermissionNotFound
}
