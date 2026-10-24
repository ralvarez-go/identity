package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// CountUsersWithRole returns how many ACTIVE (status active, not soft-deleted)
// users hold roleID. It satisfies identity.RoleMemberCounter.
func (s *Store) CountUsersWithRole(ctx context.Context, roleID string) (int, error) {
	n, err := s.q.CountUsersWithRole(ctx, roleID)
	if err != nil {
		return 0, fmt.Errorf("postgres: count users with role: %w", err)
	}
	return int(n), nil
}

// CreateRole implements auth.RoleStore.
func (s *Store) CreateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	now := time.Now()
	row, err := s.q.CreateRole(ctx, adb.CreateRoleParams{
		ID:          r.ID,
		Code:        r.Code,
		Name:        r.Name,
		Description: pgkit.OptText(r.Description),
		CreatedAt:   pgkit.Timestamptz(now),
		UpdatedAt:   pgkit.Timestamptz(now),
		AppID:       scope.ApplicationID(ctx),
	})
	if err != nil {
		if pgerr.IsUniqueViolation(err) {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
		return auth.Role{}, fmt.Errorf("postgres: create role: %w", err)
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// GetRoleByID implements auth.RoleStore.
func (s *Store) GetRoleByID(ctx context.Context, id string) (auth.Role, error) {
	row, err := s.q.GetRoleByID(ctx, adb.GetRoleByIDParams{ID: id, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return auth.Role{}, pgkit.MapNoRows(err, auth.ErrRoleNotFound, "postgres: get role by id")
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// GetRoleByCode implements auth.RoleStore.
func (s *Store) GetRoleByCode(ctx context.Context, code string) (auth.Role, error) {
	row, err := s.q.GetRoleByCode(ctx, adb.GetRoleByCodeParams{Code: code, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return auth.Role{}, pgkit.MapNoRows(err, auth.ErrRoleNotFound, "postgres: get role by code")
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// ListRoles implements auth.RoleStore.
func (s *Store) ListRoles(ctx context.Context) ([]auth.Role, error) {
	rows, err := s.q.ListRoles(ctx, scope.ApplicationID(ctx))
	if err != nil {
		return nil, fmt.Errorf("postgres: list roles: %w", err)
	}
	roles := make([]auth.Role, len(rows))
	for i, r := range rows {
		roles[i] = rowToRole(r.ID, r.Code, r.Name, r.Description)
	}
	return roles, nil
}

// UpdateRole implements auth.RoleStore.
func (s *Store) UpdateRole(ctx context.Context, r auth.Role) (auth.Role, error) {
	row, err := s.q.UpdateRole(ctx, adb.UpdateRoleParams{
		ID:          r.ID,
		Code:        r.Code,
		Name:        r.Name,
		Description: pgkit.OptText(r.Description),
		AppID:       scope.ApplicationID(ctx),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Role{}, auth.ErrRoleNotFound
		}
		if pgerr.IsUniqueViolation(err) {
			return auth.Role{}, auth.ErrRoleCodeTaken
		}
		return auth.Role{}, fmt.Errorf("postgres: update role: %w", err)
	}
	return rowToRole(row.ID, row.Code, row.Name, row.Description), nil
}

// DeleteRole implements auth.RoleStore.
func (s *Store) DeleteRole(ctx context.Context, id, deletedBy string) error {
	parsed, err := uuid.Parse(deletedBy)
	if err != nil {
		return fmt.Errorf("postgres: invalid deletedBy uuid: %w", err)
	}
	n, err := s.q.DeleteRole(ctx, adb.DeleteRoleParams{
		ID:        id,
		DeletedBy: pgkit.UUIDOf(parsed),
		AppID:     scope.ApplicationID(ctx),
	})
	if err != nil {
		return fmt.Errorf("postgres: delete role: %w", err)
	}
	if n == 0 {
		return auth.ErrRoleNotFound
	}
	return nil
}

// AssignRoleToUser implements auth.UserRoleStore.
func (s *Store) AssignRoleToUser(ctx context.Context, userID, roleID, grantedBy string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if err := s.q.AssignRoleToUser(ctx, adb.AssignRoleToUserParams{
		UserID:    userID,
		RoleID:    roleID,
		GrantedBy: grantedBy,
	}); err != nil {
		return fmt.Errorf("postgres: assign role to user: %w", err)
	}
	return nil
}

// RemoveRoleFromUser implements auth.UserRoleStore.
func (s *Store) RemoveRoleFromUser(ctx context.Context, userID, roleID string) error {
	if _, err := s.GetRoleByID(ctx, roleID); err != nil {
		return err
	}
	if err := s.q.RemoveRoleFromUser(ctx, adb.RemoveRoleFromUserParams{
		UserID: userID,
		RoleID: roleID,
	}); err != nil {
		return fmt.Errorf("postgres: remove role from user: %w", err)
	}
	return nil
}

// ListRolesForUser implements auth.UserRoleStore.
func (s *Store) ListRolesForUser(ctx context.Context, userID string) ([]auth.Role, error) {
	rows, err := s.q.ListRolesForUser(ctx, adb.ListRolesForUserParams{UserID: userID, AppID: scope.ApplicationID(ctx)})
	if err != nil {
		return nil, fmt.Errorf("postgres: list roles for user: %w", err)
	}
	roles := make([]auth.Role, len(rows))
	for i, r := range rows {
		roles[i] = rowToRole(r.ID, r.Code, r.Name, r.Description)
	}
	return roles, nil
}
