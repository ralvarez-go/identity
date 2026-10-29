package db

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
)

func setupRoleTestDB(t *testing.T) pgx.Tx { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	return testhelper.BeginTx(t, testPool)
}

func TestCreateRole(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	roleID := uuid.New().String()
	code := "admin-" + uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	role, err := queries.CreateRole(ctx, CreateRoleParams{
		PoolID:    scope.DefaultPoolID,
		AppID:     scope.DefaultApplicationID,
		ID:        roleID,
		Code:      code,
		Name:      "Administrator",
		CreatedAt: now,
		UpdatedAt: now,
	})

	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	if role.ID != roleID {
		t.Errorf("expected role ID %s, got %s", roleID, role.ID)
	}

	if role.Code != code {
		t.Errorf("expected code %q, got %s", code, role.Code)
	}
}

func TestGetRoleByCode(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	_, err := queries.CreateRole(ctx, CreateRoleParams{
		PoolID:    scope.DefaultPoolID,
		AppID:     scope.DefaultApplicationID,
		ID:        roleID,
		Code:      "user",
		Name:      "User",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	role, err := queries.GetRoleByCode(ctx, GetRoleByCodeParams{
		Code: "user", AppID: scope.DefaultApplicationID, PoolID: scope.DefaultPoolID,
	})
	if err != nil {
		t.Fatalf("failed to get role by code: %v", err)
	}

	if role.ID != roleID {
		t.Errorf("expected role ID %s, got %s", roleID, role.ID)
	}
}

func TestGetRoleByID(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	_, err := queries.CreateRole(ctx, CreateRoleParams{
		PoolID:    scope.DefaultPoolID,
		AppID:     scope.DefaultApplicationID,
		ID:        roleID,
		Code:      "guest",
		Name:      "Guest",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	role, err := queries.GetRoleByID(ctx, GetRoleByIDParams{
		ID: roleID, AppID: scope.DefaultApplicationID, PoolID: scope.DefaultPoolID,
	})
	if err != nil {
		t.Fatalf("failed to get role by ID: %v", err)
	}

	if role.Code != "guest" {
		t.Errorf("expected code 'guest', got %s", role.Code)
	}
}

func TestCreatePermission(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	permID := uuid.New().String()
	code := "users:read-" + uuid.New().String()

	perm, err := queries.CreatePermission(ctx, CreatePermissionParams{
		PoolID: scope.DefaultPoolID,
		AppID:  scope.DefaultApplicationID,
		ID:     permID,
		Code:   code,
	})

	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	if perm.Code != code {
		t.Errorf("expected code %q, got %s", code, perm.Code)
	}
}

func TestGetPermissionByCode(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	permID := uuid.New().String()

	_, err := queries.CreatePermission(ctx, CreatePermissionParams{
		PoolID: scope.DefaultPoolID,
		AppID:  scope.DefaultApplicationID,
		ID:     permID,
		Code:   "users:write",
	})
	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	perm, err := queries.GetPermissionByCode(
		ctx,
		GetPermissionByCodeParams{Code: "users:write", AppID: scope.DefaultApplicationID, PoolID: scope.DefaultPoolID},
	)
	if err != nil {
		t.Fatalf("failed to get permission by code: %v", err)
	}

	if perm.ID != permID {
		t.Errorf("expected permission ID %s, got %s", permID, perm.ID)
	}
}

func TestListPermissions(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	codes := []string{"perm:read", "perm:write", "perm:delete"}
	for _, code := range codes {
		_, err := queries.CreatePermission(ctx, CreatePermissionParams{
			PoolID: scope.DefaultPoolID,
			AppID:  scope.DefaultApplicationID,
			ID:     uuid.New().String(),
			Code:   code,
		})
		if err != nil {
			t.Fatalf("failed to create permission %s: %v", code, err)
		}
	}

	perms, err := queries.ListPermissions(ctx, ListPermissionsParams{
		AppID: scope.DefaultApplicationID, PoolID: scope.DefaultPoolID,
	})
	if err != nil {
		t.Fatalf("failed to list permissions: %v", err)
	}

	if len(perms) < len(codes) {
		t.Errorf("expected at least %d permissions, got %d", len(codes), len(perms))
	}
}

func TestAssignRoleToUser(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	// Create user
	userID := insertTestUser(t, tx, "roleuser@example.com")

	// Create role
	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	_, err := queries.CreateRole(ctx, CreateRoleParams{
		PoolID:    scope.DefaultPoolID,
		AppID:     scope.DefaultApplicationID,
		ID:        roleID,
		Code:      "admin-" + uuid.New().String(),
		Name:      "Admin",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	// Assign role to user
	err = queries.AssignRoleToUser(ctx, AssignRoleToUserParams{
		PoolID:    scope.DefaultPoolID,
		UserID:    userID,
		RoleID:    roleID,
		GrantedBy: userID,
	})
	if err != nil {
		t.Fatalf("failed to assign role to user: %v", err)
	}

	// Verify assignment
	roles, err := queries.ListRolesForUser(
		ctx,
		ListRolesForUserParams{UserID: userID, AppID: scope.DefaultApplicationID, PoolID: scope.DefaultPoolID},
	)
	if err != nil {
		t.Fatalf("failed to get user roles: %v", err)
	}

	if len(roles) != 1 {
		t.Errorf("expected 1 role, got %d", len(roles))
	}

	if len(roles) > 0 && roles[0].ID != roleID {
		t.Errorf("expected role ID %s, got %s", roleID, roles[0].ID)
	}
}

func TestSetRolePermission(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	// Create permission
	permID := uuid.New().String()
	_, err := queries.CreatePermission(ctx, CreatePermissionParams{
		PoolID: scope.DefaultPoolID,
		AppID:  scope.DefaultApplicationID,
		ID:     permID,
		Code:   "users:read-" + uuid.New().String(),
	})
	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	// Create role
	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	_, err = queries.CreateRole(ctx, CreateRoleParams{
		PoolID:    scope.DefaultPoolID,
		AppID:     scope.DefaultApplicationID,
		ID:        roleID,
		Code:      "admin-" + uuid.New().String(),
		Name:      "Admin",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	// Assign permission to role
	err = queries.SetRolePermission(ctx, SetRolePermissionParams{
		PoolID:       scope.DefaultPoolID,
		RoleID:       roleID,
		PermissionID: permID,
	})
	if err != nil {
		t.Fatalf("failed to set role permission: %v", err)
	}

	// Verify assignment
	perms, err := queries.ListPermissionsForRole(ctx, ListPermissionsForRoleParams{
		RoleID: roleID, PoolID: scope.DefaultPoolID,
	})
	if err != nil {
		t.Fatalf("failed to list permissions for role: %v", err)
	}

	if len(perms) != 1 {
		t.Errorf("expected 1 permission, got %d", len(perms))
	}
}

func TestGetPermissionsForUser(t *testing.T) {
	t.Parallel()
	tx := setupRoleTestDB(t)
	queries := New(tx)
	ctx := context.Background()

	// Create user
	userID := insertTestUser(t, tx, "permuser@example.com")

	// Create role
	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	_, err := queries.CreateRole(ctx, CreateRoleParams{
		PoolID:    scope.DefaultPoolID,
		AppID:     scope.DefaultApplicationID,
		ID:        roleID,
		Code:      "admin-" + uuid.New().String(),
		Name:      "Admin",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	// Create permission
	permID := uuid.New().String()
	_, err = queries.CreatePermission(ctx, CreatePermissionParams{
		PoolID: scope.DefaultPoolID,
		AppID:  scope.DefaultApplicationID,
		ID:     permID,
		Code:   "users:read-" + uuid.New().String(),
	})
	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	// Assign role to user
	err = queries.AssignRoleToUser(ctx, AssignRoleToUserParams{
		PoolID:    scope.DefaultPoolID,
		UserID:    userID,
		RoleID:    roleID,
		GrantedBy: userID,
	})
	if err != nil {
		t.Fatalf("failed to assign role: %v", err)
	}

	// Assign permission to role
	err = queries.SetRolePermission(ctx, SetRolePermissionParams{
		PoolID:       scope.DefaultPoolID,
		RoleID:       roleID,
		PermissionID: permID,
	})
	if err != nil {
		t.Fatalf("failed to set role permission: %v", err)
	}

	// Get permissions for user
	perms, err := queries.GetPermissionsForUser(
		ctx,
		GetPermissionsForUserParams{UserID: userID, AppID: scope.DefaultApplicationID, PoolID: scope.DefaultPoolID},
	)
	if err != nil {
		t.Fatalf("failed to get user permissions: %v", err)
	}

	if len(perms) != 1 {
		t.Errorf("expected 1 permission, got %d", len(perms))
	}
}
