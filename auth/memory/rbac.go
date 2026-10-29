package memory

import (
	"context"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// CreateRole implements auth.RoleStore: role codes are unique per application
// among live roles.
func (s *Store) CreateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Role{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	for _, cur := range s.roles {
		if !cur.deleted && cur.appID == app && cur.poolID == pool && cur.role.Code == r.Code {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
	}
	s.roles[r.ID] = roleRecord{role: r, appID: app, poolID: pool}

	return r, nil
}

// UpdateRole implements auth.RoleStore.
func (s *Store) UpdateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Role{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	if _, ok := s.roleOf(r.ID, app, pool); !ok {
		return auth.Role{}, auth.ErrRoleNotFound
	}
	for id, other := range s.roles {
		if id != r.ID && !other.deleted && other.appID == app && other.poolID == pool && other.role.Code == r.Code {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
	}
	s.roles[r.ID] = roleRecord{role: r, appID: app, poolID: pool}

	return r, nil
}

// DeleteRole implements auth.RoleStore: the role is soft-deleted, so its id
// stays valid for existing user_roles rows.
func (s *Store) DeleteRole(ctx context.Context, id, _ string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	cur, ok := s.roles[id]
	if !ok || cur.deleted || cur.appID != app || cur.poolID != pool {
		return auth.ErrRoleNotFound
	}
	cur.deleted = true
	s.roles[id] = cur

	return nil
}

// GetRoleByID implements auth.RoleStore.
func (s *Store) GetRoleByID(ctx context.Context, id string) (auth.Role, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Role{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.roleOf(id, scope.ApplicationID(ctx), scope.Pool(ctx))
	if !ok {
		return auth.Role{}, auth.ErrRoleNotFound
	}

	return r, nil
}

// GetRoleByCode implements auth.RoleStore.
func (s *Store) GetRoleByCode(ctx context.Context, code string) (auth.Role, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Role{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	for _, cur := range s.roles {
		if !cur.deleted && cur.appID == app && cur.poolID == pool && cur.role.Code == code {
			return cur.role, nil
		}
	}

	return auth.Role{}, auth.ErrRoleNotFound
}

// ListRoles implements auth.RoleStore: the live roles of the application on
// the context, ordered by name.
func (s *Store) ListRoles(ctx context.Context) ([]auth.Role, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.sortedRoles(scope.ApplicationID(ctx), scope.Pool(ctx), nil), nil
}

// AssignRoleToUser implements auth.UserRoleStore. Repeating an assignment is a
// no-op, and the role must exist in the application on the context.
func (s *Store) AssignRoleToUser(ctx context.Context, userID, roleID, _ string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.roleOf(roleID, scope.ApplicationID(ctx), scope.Pool(ctx)); !ok {
		return auth.ErrRoleNotFound
	}
	if s.userRoles[userID] == nil {
		s.userRoles[userID] = map[string]struct{}{}
	}
	s.userRoles[userID][roleID] = struct{}{}

	return nil
}

// RemoveRoleFromUser implements auth.UserRoleStore.
func (s *Store) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.roleOf(roleID, scope.ApplicationID(ctx), scope.Pool(ctx)); !ok {
		return auth.ErrRoleNotFound
	}
	delete(s.userRoles[userID], roleID)

	return nil
}

// ListRolesForUser implements auth.UserRoleStore: the user's live roles in the
// application on the context, ordered by name.
func (s *Store) ListRolesForUser(ctx context.Context, userID string) ([]auth.Role, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// A user with no grants has no map; sortedRoles reads a nil one as "no filter"
	// and would list every role.
	granted := s.userRoles[userID]
	if granted == nil {
		granted = map[string]struct{}{}
	}

	return s.sortedRoles(scope.ApplicationID(ctx), scope.Pool(ctx), granted), nil
}

// CreatePermission implements auth.PermissionStore: codes are unique per
// application.
func (s *Store) CreatePermission(ctx context.Context, p auth.Permission) (auth.Permission, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Permission{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	for _, cur := range s.permissions {
		if cur.appID == app && cur.poolID == pool && cur.permission.Code == p.Code {
			return auth.Permission{}, auth.ErrPermissionCodeTaken
		}
	}
	s.permissions[p.ID] = permissionRecord{permission: p, appID: app, poolID: pool}

	return p, nil
}

// GetPermissionByID implements auth.PermissionStore.
func (s *Store) GetPermissionByID(ctx context.Context, id string) (auth.Permission, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Permission{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	p, ok := s.permissions[id]
	if !ok || p.appID != scope.ApplicationID(ctx) || p.poolID != scope.Pool(ctx) {
		return auth.Permission{}, auth.ErrPermissionNotFound
	}

	return p.permission, nil
}

// GetPermissionByCode implements auth.PermissionStore.
func (s *Store) GetPermissionByCode(ctx context.Context, code string) (auth.Permission, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Permission{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	for _, cur := range s.permissions {
		if cur.appID == app && cur.poolID == pool && cur.permission.Code == code {
			return cur.permission, nil
		}
	}

	return auth.Permission{}, auth.ErrPermissionNotFound
}

// ListPermissions implements auth.PermissionStore: the application's catalog,
// ordered by code.
func (s *Store) ListPermissions(ctx context.Context) ([]auth.Permission, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.sortedPermissions(scope.ApplicationID(ctx), scope.Pool(ctx), nil), nil
}

// ListPermissionsForRole implements auth.PermissionStore.
func (s *Store) ListPermissionsForRole(ctx context.Context, roleID string) ([]auth.Permission, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.roleOf(roleID, scope.ApplicationID(ctx), scope.Pool(ctx)); !ok {
		return nil, auth.ErrRoleNotFound
	}

	return s.sortedPermissions("", scope.Pool(ctx), s.rolePerms[roleID]), nil
}

// GetPermissionsForUser implements auth.PermissionStore: the distinct codes a
// user's live roles in the application on the context grant, ordered by code.
func (s *Store) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	roleIDs := s.userRoles[userID]
	granted := map[string]struct{}{}
	for roleID := range roleIDs {
		if _, ok := s.roleOf(roleID, scope.ApplicationID(ctx), scope.Pool(ctx)); !ok {
			continue
		}
		for permID := range s.rolePerms[roleID] {
			granted[permID] = struct{}{}
		}
	}
	perms := s.sortedPermissions("", scope.Pool(ctx), granted)
	codes := make([]string, len(perms))
	for i, p := range perms {
		codes[i] = p.Code
	}

	return codes, nil
}

// SetRolePermission implements auth.PermissionStore. Repeating a grant is a
// no-op, and both the role and the permission must belong to the application
// on the context.
func (s *Store) SetRolePermission(ctx context.Context, roleID, permID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	if _, ok := s.roleOf(roleID, app, pool); !ok {
		return auth.ErrRoleNotFound
	}
	if p, ok := s.permissions[permID]; !ok || p.appID != app || p.poolID != pool {
		return auth.ErrPermissionNotFound
	}
	if s.rolePerms[roleID] == nil {
		s.rolePerms[roleID] = map[string]struct{}{}
	}
	s.rolePerms[roleID][permID] = struct{}{}

	return nil
}

// RemoveRolePermission implements auth.PermissionStore.
func (s *Store) RemoveRolePermission(ctx context.Context, roleID, permID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app, pool := scope.ApplicationID(ctx), scope.Pool(ctx)
	if _, ok := s.roleOf(roleID, app, pool); !ok {
		return auth.ErrRoleNotFound
	}
	if p, ok := s.permissions[permID]; !ok || p.appID != app || p.poolID != pool {
		return auth.ErrPermissionNotFound
	}
	delete(s.rolePerms[roleID], permID)

	return nil
}
