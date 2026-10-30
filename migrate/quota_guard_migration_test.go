package migrate_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrate"
)

// tenantQuotaMigration is the migration that keeps every writer to the tenant's ceiling.
const tenantQuotaMigration = 50

// at049 returns a database migrated up to the migration before the quota triggers.
func at049(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	t.Cleanup(cancel)
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, tenantQuotaMigration-1); err != nil {
		t.Fatalf("UpTo %d: %v", tenantQuotaMigration-1, err)
	}

	return db, ctx
}

func TestTenantQuotaMigration_createsTheTriggersAndRollsBack(t *testing.T) {
	t.Parallel()
	db, ctx := at049(t)

	const triggers = `SELECT count(*) FROM pg_trigger
	   WHERE tgname IN ('user_pools_tenant_quota', 'applications_tenant_quota') AND NOT tgisinternal`
	if n := countObjects(ctx, t, db, triggers); n != 0 {
		t.Fatalf("quota triggers before the migration = %d, want 0", n)
	}
	if err := upTo(ctx, t, db, tenantQuotaMigration); err != nil {
		t.Fatalf("Up to %d: %v", tenantQuotaMigration, err)
	}
	if n := countObjects(ctx, t, db, triggers); n != 2 {
		t.Errorf("quota triggers = %d, want 2", n)
	}

	// The seeded default tenant is under its ceiling: creating a pool there still works with the
	// triggers on.
	exec(
		ctx, t, db,
		`INSERT INTO user_pools (id, code, name) VALUES (gen_random_uuid(), 'migration-pool', 'p')`,
	)

	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.DownTo(ctx, tenantQuotaMigration-1); err != nil {
		t.Fatalf("DownTo %d: %v", tenantQuotaMigration-1, err)
	}
	if n := countObjects(ctx, t, db, triggers); n != 0 {
		t.Errorf("quota triggers after the rollback = %d, want 0", n)
	}
	const functions = `SELECT count(*) FROM pg_proc
	   WHERE proname IN ('user_pools_tenant_quota_guard', 'applications_tenant_quota_guard')`
	if n := countObjects(ctx, t, db, functions); n != 0 {
		t.Errorf("quota guard functions after the rollback = %d, want 0", n)
	}
}
