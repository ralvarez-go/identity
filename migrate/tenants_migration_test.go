package migrate_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrate"
)

const (
	// tenantsMigration is the migration that adds the tenants (ADR 0009).
	tenantsMigration = 48

	defaultTenantID = "00000000-0000-7000-8000-000000000003"
	rootTenantID    = "00000000-0000-7000-8000-000000000004"
	defaultPoolID   = "00000000-0000-7000-8000-000000000001"

	rootPoolID  = "00000000-0000-7000-8000-0000000000a1"
	otherPoolID = "00000000-0000-7000-8000-0000000000b1"
	goneAppPool = "00000000-0000-7000-8000-0000000000c1"
	insertPool  = `INSERT INTO user_pools (id, code, name) VALUES ($1::text::uuid, $2, $2)`
	insertApp   = `INSERT INTO applications (id, code, name, pool_id, is_root, deleted_at)
	   VALUES (gen_random_uuid(), $2, $2, $1::text::uuid, $3, CASE WHEN $4 THEN now() END)`
	tenantOfSQL = `SELECT tenant_id::text FROM user_pools WHERE id = $1::text::uuid`
	poolsOfSQL  = `SELECT coalesce(admin_pool_id::text, ''), coalesce(default_pool_id::text, '')
	   FROM tenants WHERE id = $1::text::uuid`
)

// at047 returns a database migrated up to the migration before the tenants.
func at047(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	t.Cleanup(cancel)
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, tenantsMigration-1); err != nil {
		t.Fatalf("UpTo %d: %v", tenantsMigration-1, err)
	}

	return db, ctx
}

func exec(ctx context.Context, t *testing.T, db *sql.DB, stmt string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, stmt, args...); err != nil {
		t.Fatalf("%.50q: %v", stmt, err)
	}
}

func up(ctx context.Context, t *testing.T, db *sql.DB) error {
	t.Helper()
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	_, err = p.UpTo(ctx, tenantsMigration)

	return err //nolint:wrapcheck // the test inspects the message
}

func scan(ctx context.Context, t *testing.T, db *sql.DB, query string, args []any, dest ...any) {
	t.Helper()
	if err := db.QueryRowContext(ctx, query, args...).Scan(dest...); err != nil {
		t.Fatalf("%.50q: %v", query, err)
	}
}

func TestTenantsMigration_backfillsEveryExistingPool(t *testing.T) {
	t.Parallel()
	db, ctx := at047(t)
	exec(ctx, t, db, insertPool, rootPoolID, "operators")
	exec(ctx, t, db, insertApp, rootPoolID, "console", true, false)
	exec(ctx, t, db, insertPool, otherPoolID, "customer")
	exec(ctx, t, db, insertApp, otherPoolID, "shop", false, false)
	// A pool whose only root application was deleted is an ordinary pool.
	exec(ctx, t, db, insertPool, goneAppPool, "retired")
	exec(ctx, t, db, insertApp, goneAppPool, "old-console", true, true)

	if err := up(ctx, t, db); err != nil {
		t.Fatalf("Up to %d: %v", tenantsMigration, err)
	}

	for pool, want := range map[string]string{
		rootPoolID: rootTenantID, otherPoolID: defaultTenantID, goneAppPool: defaultTenantID, defaultPoolID: defaultTenantID,
	} {
		var got string
		scan(ctx, t, db, tenantOfSQL, []any{pool}, &got)
		if got != want {
			t.Errorf("pool %s belongs to tenant %s, want %s", pool, got, want)
		}
	}
	var admin, def string
	scan(ctx, t, db, poolsOfSQL, []any{rootTenantID}, &admin, &def)
	if admin != rootPoolID || def != rootPoolID {
		t.Errorf("root tenant pools = %s, %s; want the pool that holds the root application", admin, def)
	}
	scan(ctx, t, db, poolsOfSQL, []any{defaultTenantID}, &admin, &def)
	if admin != defaultPoolID || def != defaultPoolID {
		t.Errorf("default tenant pools = %s, %s; want the historical default pool", admin, def)
	}
}

func TestTenantsMigration_withoutARootApplicationTheRootTenantWaitsForEnsureRoot(t *testing.T) {
	t.Parallel()
	db, ctx := at047(t)
	if err := up(ctx, t, db); err != nil {
		t.Fatalf("Up: %v", err)
	}
	var admin, def string
	scan(ctx, t, db, poolsOfSQL, []any{rootTenantID}, &admin, &def)
	if admin != "" || def != "" {
		t.Errorf("root tenant pools = %q, %q; want none until the root pool is seeded", admin, def)
	}
}

func TestTenantsMigration_refusesARootApplicationInTheDefaultPool(t *testing.T) {
	t.Parallel()
	db, ctx := at047(t)
	exec(ctx, t, db, insertApp, defaultPoolID, "console", true, false)

	err := up(ctx, t, db)
	if err == nil || !strings.Contains(err.Error(), "root application") {
		t.Fatalf("Up = %v, want a refusal that names the root application in the default pool", err)
	}
}

func TestTenantsMigration_rollsBack(t *testing.T) {
	t.Parallel()
	db, ctx := at047(t)
	if err := up(ctx, t, db); err != nil {
		t.Fatalf("Up: %v", err)
	}
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.DownTo(ctx, tenantsMigration-1); err != nil {
		t.Fatalf("DownTo %d: %v", tenantsMigration-1, err)
	}
	var n int
	scan(ctx, t, db, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'tenants'`, nil, &n)
	if n != 0 {
		t.Error("the tenants table survived the rollback")
	}
	// The guard function is the 047 one again: renaming a pool still works as a superuser.
	exec(ctx, t, db, `UPDATE user_pools SET name = 'x' WHERE id = $1::text::uuid`, defaultPoolID)
}
