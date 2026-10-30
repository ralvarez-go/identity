package migrate_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrate"
)

// tenantsGuardMigration is the migration that keeps the platform columns of a tenant from the
// tenant's own connection (ADR 0009, decision 13).
const tenantsGuardMigration = 49

// at048 returns a database migrated up to the migration before the tenants guard.
func at048(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	t.Cleanup(cancel)
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, tenantsGuardMigration-1); err != nil {
		t.Fatalf("UpTo %d: %v", tenantsGuardMigration-1, err)
	}

	return db, ctx
}

// upTo applies the migrations up to version and returns the error.
func upTo(ctx context.Context, t *testing.T, db *sql.DB, version int64) error {
	t.Helper()
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, version); err != nil {
		return fmt.Errorf("up to %d: %w", version, err)
	}

	return nil
}

// countObjects counts the catalog rows a name matches: a trigger or a function.
func countObjects(ctx context.Context, t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	scan(ctx, t, db, query, nil, &n)

	return n
}

func TestTenantsGuardMigration_createsTheGuardAndRollsBack(t *testing.T) {
	t.Parallel()
	db, ctx := at048(t)

	// Before the guard a superuser changes the ceiling; the guard must not take that away.
	exec(ctx, t, db, `UPDATE tenants SET max_pools = 7 WHERE id = $1::text::uuid`, rootTenantID)
	if err := upTo(ctx, t, db, tenantsGuardMigration); err != nil {
		t.Fatalf("Up to %d: %v", tenantsGuardMigration, err)
	}

	const triggerCount = `SELECT count(*) FROM pg_trigger
	   WHERE tgname = 'tenants_platform_columns' AND NOT tgisinternal`
	if n := countObjects(ctx, t, db, triggerCount); n != 1 {
		t.Fatalf("tenants_platform_columns triggers = %d, want 1", n)
	}
	// The platform role (the container's superuser) keeps the row, ceilings, code and name.
	exec(
		ctx, t, db,
		`UPDATE tenants SET max_pools = 9, code = 'operators', name = 'Operators'
		  WHERE id = $1::text::uuid`, rootTenantID,
	)

	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.DownTo(ctx, tenantsGuardMigration-1); err != nil {
		t.Fatalf("DownTo %d: %v", tenantsGuardMigration-1, err)
	}
	if n := countObjects(ctx, t, db, triggerCount); n != 0 {
		t.Errorf("tenants_platform_columns triggers after the rollback = %d, want 0", n)
	}
	const functionCount = `SELECT count(*) FROM pg_proc WHERE proname = 'tenants_platform_columns_guard'`
	if n := countObjects(ctx, t, db, functionCount); n != 0 {
		t.Errorf("tenants_platform_columns_guard functions after the rollback = %d, want 0", n)
	}
}
