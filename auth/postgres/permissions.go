package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// CreatePermission implements auth.PermissionStore.
func (s *Store) CreatePermission(ctx context.Context, p auth.Permission) (auth.Permission, error) {
	row, err := s.q.CreatePermission(ctx, adb.CreatePermissionParams{
		ID:          p.ID,
		Code:        p.Code,
		Description: pgkit.OptText(p.Description),
		AppID:       scope.ApplicationID(ctx),
		PoolID:      scope.Pool(ctx),
	})
	if err != nil {
		if pgerr.IsUniqueViolation(err) {
			return auth.Permission{}, auth.ErrPermissionCodeTaken
		}
		return auth.Permission{}, fmt.Errorf("postgres: create permission: %w", err)
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: pgkit.TextPtr(row.Description)}, nil
}

// GetPermissionByID implements auth.PermissionStore.
func (s *Store) GetPermissionByID(ctx context.Context, id string) (auth.Permission, error) {
	row, err := s.q.GetPermissionByID(ctx, adb.GetPermissionByIDParams{
		ID: id, AppID: scope.ApplicationID(ctx), PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return auth.Permission{}, pgkit.MapNoRows(err, auth.ErrPermissionNotFound, "postgres: get permission by id")
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: pgkit.TextPtr(row.Description)}, nil
}

// GetPermissionByCode implements auth.PermissionStore.
func (s *Store) GetPermissionByCode(ctx context.Context, code string) (auth.Permission, error) {
	row, err := s.q.GetPermissionByCode(ctx, adb.GetPermissionByCodeParams{
		Code: code, AppID: scope.ApplicationID(ctx), PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return auth.Permission{}, pgkit.MapNoRows(err, auth.ErrPermissionNotFound, "postgres: get permission by code")
	}
	return auth.Permission{ID: row.ID, Code: row.Code, Description: pgkit.TextPtr(row.Description)}, nil
}

// ListPermissions implements auth.PermissionStore.
func (s *Store) ListPermissions(ctx context.Context) ([]auth.Permission, error) {
	rows, err := s.q.ListPermissions(ctx, adb.ListPermissionsParams{
		AppID: scope.ApplicationID(ctx), PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list permissions: %w", err)
	}
	perms := make([]auth.Permission, len(rows))
	for i, r := range rows {
		perms[i] = auth.Permission{ID: r.ID, Code: r.Code, Description: pgkit.TextPtr(r.Description)}
	}
	return perms, nil
}

// ListPermissionsForRole implements auth.PermissionStore.
func (s *Store) ListPermissionsForRole(ctx context.Context, roleID string) ([]auth.Permission, error) {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return nil, err
	}
	rows, err := s.q.ListPermissionsForRole(ctx, adb.ListPermissionsForRoleParams{
		RoleID: roleID, PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list permissions for role: %w", err)
	}
	perms := make([]auth.Permission, len(rows))
	for i, r := range rows {
		perms[i] = auth.Permission{ID: r.ID, Code: r.Code, Description: pgkit.TextPtr(r.Description)}
	}
	return perms, nil
}

// GetPermissionsForUser implements auth.PermissionStore.
func (s *Store) GetPermissionsForUser(ctx context.Context, userID string) ([]string, error) {
	codes, err := s.q.GetPermissionsForUser(
		ctx,
		adb.GetPermissionsForUserParams{
			UserID: userID, AppID: scope.ApplicationID(ctx), PoolID: scope.Pool(ctx),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: get permissions for user: %w", err)
	}
	return codes, nil
}

// SetRolePermission implements auth.PermissionStore.
func (s *Store) SetRolePermission(ctx context.Context, roleID, permID string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if _, err := s.GetPermissionByID(ctx, permID); err != nil {
		return err
	}
	if err := s.q.SetRolePermission(ctx, adb.SetRolePermissionParams{
		RoleID:       roleID,
		PermissionID: permID,
		PoolID:       scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: set role permission: %w", err)
	}
	return nil
}

// RemoveRolePermission implements auth.PermissionStore.
func (s *Store) RemoveRolePermission(ctx context.Context, roleID, permID string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if _, err := s.GetPermissionByID(ctx, permID); err != nil {
		return err
	}
	if err := s.q.RemoveRolePermission(ctx, adb.RemoveRolePermissionParams{
		RoleID:       roleID,
		PermissionID: permID,
		PoolID:       scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: remove role permission: %w", err)
	}
	return nil
}
