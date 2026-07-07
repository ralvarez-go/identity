package db

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/internal/testhelper"
)

func setupRoleTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	cfg := testhelper.GetDBConfig()
	pool := testhelper.ConnectDB(t, cfg)
	testhelper.TruncateTables(t, pool, []string{
		"role_permissions",
		"user_roles",
		"roles",
		"permissions",
		"users",
	})
	return pool
}

func TestCreateRole(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	role, err := queries.CreateRole(ctx, CreateRoleParams{
		ID:        roleID,
		Code:      "admin",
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

	if role.Code != "admin" {
		t.Errorf("expected code 'admin', got %s", role.Code)
	}
}

func TestGetRoleByCode(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	_, err := queries.CreateRole(ctx, CreateRoleParams{
		ID:        roleID,
		Code:      "user",
		Name:      "User",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	role, err := queries.GetRoleByCode(ctx, "user")
	if err != nil {
		t.Fatalf("failed to get role by code: %v", err)
	}

	if role.ID != roleID {
		t.Errorf("expected role ID %s, got %s", roleID, role.ID)
	}
}

func TestGetRoleByID(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}

	_, err := queries.CreateRole(ctx, CreateRoleParams{
		ID:        roleID,
		Code:      "guest",
		Name:      "Guest",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	role, err := queries.GetRoleByID(ctx, roleID)
	if err != nil {
		t.Fatalf("failed to get role by ID: %v", err)
	}

	if role.Code != "guest" {
		t.Errorf("expected code 'guest', got %s", role.Code)
	}
}

func TestCreatePermission(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	permID := uuid.New().String()

	perm, err := queries.CreatePermission(ctx, CreatePermissionParams{
		ID:   permID,
		Code: "users:read",
	})

	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	if perm.Code != "users:read" {
		t.Errorf("expected code 'users:read', got %s", perm.Code)
	}
}

func TestGetPermissionByCode(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	permID := uuid.New().String()

	_, err := queries.CreatePermission(ctx, CreatePermissionParams{
		ID:   permID,
		Code: "users:write",
	})
	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	perm, err := queries.GetPermissionByCode(ctx, "users:write")
	if err != nil {
		t.Fatalf("failed to get permission by code: %v", err)
	}

	if perm.ID != permID {
		t.Errorf("expected permission ID %s, got %s", permID, perm.ID)
	}
}

func TestListPermissions(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	codes := []string{"perm:read", "perm:write", "perm:delete"}
	for _, code := range codes {
		_, err := queries.CreatePermission(ctx, CreatePermissionParams{
			ID:   uuid.New().String(),
			Code: code,
		})
		if err != nil {
			t.Fatalf("failed to create permission %s: %v", code, err)
		}
	}

	perms, err := queries.ListPermissions(ctx)
	if err != nil {
		t.Fatalf("failed to list permissions: %v", err)
	}

	if len(perms) < len(codes) {
		t.Errorf("expected at least %d permissions, got %d", len(codes), len(perms))
	}
}

func TestAssignRoleToUser(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	// Create user
	userID := insertTestUser(t, pool, "roleuser@example.com")

	// Create role
	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	_, err := queries.CreateRole(ctx, CreateRoleParams{
		ID:        roleID,
		Code:      "admin",
		Name:      "Admin",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	// Assign role to user
	err = queries.AssignRoleToUser(ctx, AssignRoleToUserParams{
		UserID:    userID,
		RoleID:    roleID,
		GrantedBy: userID,
	})
	if err != nil {
		t.Fatalf("failed to assign role to user: %v", err)
	}

	// Verify assignment
	roles, err := queries.ListRolesForUser(ctx, userID)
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
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	// Create permission
	permID := uuid.New().String()
	_, err := queries.CreatePermission(ctx, CreatePermissionParams{
		ID:   permID,
		Code: "users:read",
	})
	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	// Create role
	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	_, err = queries.CreateRole(ctx, CreateRoleParams{
		ID:        roleID,
		Code:      "admin",
		Name:      "Admin",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("failed to create role: %v", err)
	}

	// Assign permission to role
	err = queries.SetRolePermission(ctx, SetRolePermissionParams{
		RoleID:       roleID,
		PermissionID: permID,
	})
	if err != nil {
		t.Fatalf("failed to set role permission: %v", err)
	}

	// Verify assignment
	perms, err := queries.ListPermissionsForRole(ctx, roleID)
	if err != nil {
		t.Fatalf("failed to list permissions for role: %v", err)
	}

	if len(perms) != 1 {
		t.Errorf("expected 1 permission, got %d", len(perms))
	}
}

func TestGetPermissionsForUser(t *testing.T) {
	t.Parallel()
	pool := setupRoleTestDB(t)
	queries := New(pool)
	ctx := context.Background()

	// Create user
	userID := insertTestUser(t, pool, "permuser@example.com")

	// Create role
	roleID := uuid.New().String()
	now := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	_, err := queries.CreateRole(ctx, CreateRoleParams{
		ID:        roleID,
		Code:      "admin",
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
		ID:   permID,
		Code: "users:read",
	})
	if err != nil {
		t.Fatalf("failed to create permission: %v", err)
	}

	// Assign role to user
	err = queries.AssignRoleToUser(ctx, AssignRoleToUserParams{
		UserID:    userID,
		RoleID:    roleID,
		GrantedBy: userID,
	})
	if err != nil {
		t.Fatalf("failed to assign role: %v", err)
	}

	// Assign permission to role
	err = queries.SetRolePermission(ctx, SetRolePermissionParams{
		RoleID:       roleID,
		PermissionID: permID,
	})
	if err != nil {
		t.Fatalf("failed to set role permission: %v", err)
	}

	// Get permissions for user
	perms, err := queries.GetPermissionsForUser(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get user permissions: %v", err)
	}

	if len(perms) != 1 {
		t.Errorf("expected 1 permission, got %d", len(perms))
	}
}
