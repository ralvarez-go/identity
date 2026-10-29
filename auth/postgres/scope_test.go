package postgres

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

// insertApplicationSQL seeds an application in a pool.
const insertApplicationSQL = `INSERT INTO applications (id, code, name, pool_id) VALUES ($1, $2, $2, $3)`

// newApp inserts an application in the default pool, returning the app id. The
// RBAC cases grant roles to users of that pool: a role can only be granted inside
// its own pool.
func newApp(t *testing.T, tx pgx.Tx, code string) string {
	t.Helper()

	return newAppInPool(t, tx, tenancy.DefaultPoolID, code)
}

// newAppInPool inserts an application in pool, returning the app id.
func newAppInPool(t *testing.T, tx pgx.Tx, pool, code string) string {
	t.Helper()

	appID := uuid.New().String()
	if _, err := tx.Exec(context.Background(), insertApplicationSQL, appID, code, pool); err != nil {
		t.Fatalf("seed application: %v", err)
	}

	return appID
}

func TestRolesAndPermissionsResolvePerApplication(t *testing.T) {
	t.Parallel()
	store, tx := newTestStore(t)
	appA := newApp(t, tx, "app-a-"+uuid.New().String()[:8])
	appB := newApp(t, tx, "app-b-"+uuid.New().String()[:8])
	ctxA := scope.WithApplication(context.Background(), appA, "a")
	ctxB := scope.WithApplication(context.Background(), appB, "b")

	// The same role and permission codes in two applications do not collide.
	roleA, err := store.CreateRole(ctxA, auth.Role{ID: uuid.New().String(), Code: "editor", Name: "Editor A"})
	if err != nil {
		t.Fatalf("role in a: %v", err)
	}
	roleB, err := store.CreateRole(ctxB, auth.Role{ID: uuid.New().String(), Code: "editor", Name: "Editor B"})
	if err != nil {
		t.Fatalf("role in b: %v", err)
	}
	permA, err := store.CreatePermission(ctxA, auth.Permission{ID: uuid.New().String(), Code: "users:write"})
	if err != nil {
		t.Fatalf("permission in a: %v", err)
	}
	if _, err := store.CreatePermission(
		ctxB,
		auth.Permission{ID: uuid.New().String(), Code: "users:write"},
	); err != nil {
		t.Fatalf("permission in b: %v", err)
	}

	// Lookups are per application.
	got, err := store.GetRoleByCode(ctxA, "editor")
	if err != nil || got.ID != roleA.ID {
		t.Fatalf("role by code in a: %+v, %v", got, err)
	}
	got, err = store.GetRoleByCode(ctxB, "editor")
	if err != nil || got.ID != roleB.ID {
		t.Fatalf("role by code in b: %+v, %v", got, err)
	}
	if _, err := store.GetRoleByCode(context.Background(), "editor"); !errors.Is(err, auth.ErrRoleNotFound) {
		t.Fatalf("default application must not see them: %v", err)
	}

	// A user who is admin in A only has no authority in B.
	userID := insertTestUser(t, tx)
	if err := store.SetRolePermission(ctxA, roleA.ID, permA.ID); err != nil {
		t.Fatalf("grant permission: %v", err)
	}
	if err := store.AssignRoleToUser(ctxA, userID, roleA.ID, userID); err != nil {
		t.Fatalf("assign role: %v", err)
	}

	inA, err := store.GetPermissionsForUser(ctxA, userID)
	if err != nil || len(inA) != 1 || inA[0] != "users:write" {
		t.Fatalf("permissions in a = %v, %v", inA, err)
	}
	inB, err := store.GetPermissionsForUser(ctxB, userID)
	if err != nil || len(inB) != 0 {
		t.Fatalf("a role held in a must grant nothing in b: %v, %v", inB, err)
	}
	rolesB, err := store.ListRolesForUser(ctxB, userID)
	if err != nil || len(rolesB) != 0 {
		t.Fatalf("roles in b = %v, %v", rolesB, err)
	}
}
