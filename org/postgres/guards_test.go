package postgres

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// sqlstateCheckViolation is what a CHECK raises, including the suspension one of migration 051.
	sqlstateCheckViolation = "23514"

	insertApplicationSQL = `INSERT INTO applications (id, code, name, pool_id, is_root)
	   VALUES ($1::text::uuid, $2, $2, $3::text::uuid, $4)`
	setRootFlagSQL = `UPDATE applications SET is_root = $2 WHERE id = $1::text::uuid`
)

// ADR 0009: the root application is seeded and protected. Only the platform marks one, and only in
// a pool of the root tenant; a tenant-scoped connection cannot flip the flag, in either direction.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestApplications_theRootFlagNeedsThePlatformAndTheRootTenant(t *testing.T) {
	ctx := context.Background()
	restricted := testhelper.RestrictedPool(t, testPool)
	pool := testhelper.NewPool(t, testPool) // a pool of the default tenant
	rootPool := uuid.New().String()
	if _, err := testPool.Exec(ctx, `INSERT INTO user_pools (id, code, name, tenant_id)
	   VALUES ($1::text::uuid, $1::text, 'operators', $2::text::uuid)`, rootPool, org.RootTenantID); err != nil {
		t.Fatalf("insert root pool: %v", err)
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(ctx, `DELETE FROM applications WHERE pool_id = $1::text::uuid`, rootPool)
		_, _ = testPool.Exec(ctx, `DELETE FROM user_pools WHERE id = $1::text::uuid`, rootPool)
	})

	// A tenant connection creates ordinary applications and cannot mark one as root.
	err := asApp(
		ctx, t, restricted, pool, org.DefaultTenantID, insertApplicationSQL,
		uuid.New().String(), "plain-"+uuid.New().String(), pool, false,
	)
	if err != nil {
		t.Errorf("a tenant connection could not create an ordinary application: %v", err)
	}
	err = asApp(
		ctx, t, restricted, pool, org.DefaultTenantID, insertApplicationSQL,
		uuid.New().String(), "root-"+uuid.New().String(), pool, true,
	)
	if !pgerr.HasCode(err, sqlstateInsufficientPrivilege) {
		t.Errorf("a tenant connection marked an application as root = %v, want 42501", err)
	}

	// The platform marks one only in a pool of the root tenant.
	_, err = testPool.Exec(ctx, insertApplicationSQL, uuid.New().String(), "stray-"+uuid.New().String(), pool, true)
	if !pgerr.HasCode(err, sqlstateRootApplication) {
		t.Errorf("a root application outside the root tenant = %v, want %s", err, sqlstateRootApplication)
	}
	rootApp := uuid.New().String()
	if _, err = testPool.Exec(
		ctx, insertApplicationSQL, rootApp, "console-"+uuid.New().String(), rootPool, true,
	); err != nil {
		t.Errorf("the platform could not seed the root application: %v", err)
	}

	// The flag cannot be flipped from a tenant connection either.
	plain := uuid.New().String()
	if _, err = testPool.Exec(
		ctx, insertApplicationSQL, plain, "flip-"+uuid.New().String(), pool, false,
	); err != nil {
		t.Fatalf("insert a plain application: %v", err)
	}
	err = asApp(ctx, t, restricted, pool, org.DefaultTenantID, setRootFlagSQL, plain, true)
	if !pgerr.HasCode(err, sqlstateInsufficientPrivilege) {
		t.Errorf("a tenant connection flipped is_root = %v, want 42501", err)
	}
}

// The store answers the guard with the sentinels a caller can match.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestApplications_theStoreMapsTheRootGuards(t *testing.T) {
	ctx := context.Background()
	restricted := testhelper.RestrictedPool(t, testPool)
	pool := testhelper.NewPool(t, testPool)
	store := NewStore(restricted, WithRowLevelSecurity())
	tenantCtx := scope.WithPool(scope.WithTenant(ctx, org.DefaultTenantID), pool)

	plain := org.Application{
		ID: uuid.New().String(), Code: "plain-" + uuid.New().String(), Name: "Plain", PoolID: pool,
	}
	if _, err := store.CreateApplication(tenantCtx, plain); err != nil {
		t.Fatalf("CreateApplication without the flag: %v", err)
	}

	root := org.Application{
		ID: uuid.New().String(), Code: "root-" + uuid.New().String(), Name: "Root", PoolID: pool, IsRoot: true,
	}
	if _, err := store.CreateApplication(tenantCtx, root); !errors.Is(err, org.ErrPlatformRoleRequired) {
		t.Errorf("CreateApplication with the flag = %v, want org.ErrPlatformRoleRequired", err)
	}
}

// The audit trail is append-only by trigger (migration 051): a deployment that skips
// roles.AuditAppendOnly still cannot rewrite history, and the platform can prune.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestAudit_theTrailIsAppendOnly(t *testing.T) {
	ctx := context.Background()
	restricted := testhelper.RestrictedPool(t, testPool)
	id := uuid.New().String()
	if _, err := testPool.Exec(ctx, `INSERT INTO audit_events (id, pool_id, action, outcome)
	   VALUES ($1::text::uuid, $2::text::uuid, 'test.append', 'success')`, id, scope.DefaultPoolID); err != nil {
		t.Fatalf("seed an audit event: %v", err)
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(ctx, `DELETE FROM audit_events WHERE id = $1::text::uuid`, id)
	})

	for _, c := range []struct {
		name string
		stmt string
		args []any
	}{
		{"update", `UPDATE audit_events SET action = 'rewritten' WHERE id = $1::text::uuid`, []any{id}},
		{"delete", `DELETE FROM audit_events WHERE id = $1::text::uuid`, []any{id}},
		{"truncate", `TRUNCATE audit_events`, nil},
	} {
		err := asApp(ctx, t, restricted, scope.DefaultPoolID, org.DefaultTenantID, c.stmt, c.args...)
		if !pgerr.HasCode(err, sqlstateInsufficientPrivilege) {
			t.Errorf("%s as the application role = %v, want 42501", c.name, err)
		}
	}

	// The platform prunes.
	if _, err := testPool.Exec(
		ctx, `UPDATE audit_events SET action = 'test.pruned' WHERE id = $1::text::uuid`, id,
	); err != nil {
		t.Errorf("the platform could not update the trail: %v", err)
	}
	if _, err := testPool.Exec(
		ctx, `DELETE FROM audit_events WHERE id = $1::text::uuid`, id,
	); err != nil {
		t.Errorf("the platform could not delete from the trail: %v", err)
	}
}

// A suspension carries its reason, in the database too (migration 051).
func TestPools_aSuspensionCarriesItsReason(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := testhelper.NewPool(t, testPool)

	for name, stmt := range map[string]string{
		"no reason":    `UPDATE user_pools SET suspended_at = now() WHERE id = $1::text::uuid`,
		"blank reason": `UPDATE user_pools SET suspended_at = now(), suspended_reason = '   ' WHERE id = $1::text::uuid`,
	} {
		if _, err := testPool.Exec(ctx, stmt, pool); !pgerr.HasCode(err, sqlstateCheckViolation) {
			t.Errorf("%s = %v, want %s", name, err, sqlstateCheckViolation)
		}
	}
	if _, err := testPool.Exec(
		ctx, `UPDATE user_pools SET suspended_at = now(), suspended_reason = 'x' WHERE id = $1::text::uuid`, pool,
	); err != nil {
		t.Errorf("a suspension with a reason: %v", err)
	}
	if _, err := testPool.Exec(
		ctx, `UPDATE user_pools SET suspended_at = NULL, suspended_reason = NULL WHERE id = $1::text::uuid`, pool,
	); err != nil {
		t.Errorf("resume: %v", err)
	}
}
