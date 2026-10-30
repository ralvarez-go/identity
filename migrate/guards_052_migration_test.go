package migrate_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrate"
)

// integrityGuardsMigration is the migration that makes a deletion final, checks the tenant code
// shape and keeps an application's pool inside its tenant.
const integrityGuardsMigration = 52

// sqlstateCheckViolation is what the CHECK and the resurrect guard raise.
const sqlstateCheckViolation = "23514"

// at051 returns a database migrated up to the migration before the integrity guards.
func at051(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	t.Cleanup(cancel)
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, integrityGuardsMigration-1); err != nil {
		t.Fatalf("UpTo %d: %v", integrityGuardsMigration-1, err)
	}

	return db, ctx
}

func TestTenantIntegrityGuardsMigration_createsThemAndRollsBack(t *testing.T) {
	t.Parallel()
	db, ctx := at051(t)

	const triggers = `SELECT count(*) FROM pg_trigger
	   WHERE tgname IN ('user_pools_no_resurrection', 'tenants_no_resurrection',
	                    'applications_no_resurrection', 'applications_pool_tenant')
	     AND NOT tgisinternal`
	if n := countObjects(ctx, t, db, triggers); n != 0 {
		t.Fatalf("guards before the migration = %d, want 0", n)
	}
	if err := upTo(ctx, t, db, integrityGuardsMigration); err != nil {
		t.Fatalf("Up to %d: %v", integrityGuardsMigration, err)
	}
	if n := countObjects(ctx, t, db, triggers); n != 4 {
		t.Errorf("guards = %d, want 4", n)
	}

	const constraint = `SELECT count(*) FROM pg_constraint WHERE conname = 'tenants_code_shape'`
	if n := countObjects(ctx, t, db, constraint); n != 1 {
		t.Errorf("tenant code constraint = %d, want 1", n)
	}

	// The code shape holds at the database, and a deletion does not come back.
	if _, err := db.ExecContext(
		ctx, `INSERT INTO tenants (code, name) VALUES ('Acme', 'Shape')`,
	); !hasCheckViolation(err) {
		t.Errorf("an upper-case tenant code = %v, want %s", err, sqlstateCheckViolation)
	}
	exec(ctx, t, db, `INSERT INTO user_pools (code, name, deleted_at) VALUES ($1, 'Gone', now())`,
		"gone-"+strings.Repeat("a", 8))
	if _, err := db.ExecContext(
		ctx, `UPDATE user_pools SET deleted_at = NULL WHERE code = $1`, "gone-"+strings.Repeat("a", 8),
	); !hasCheckViolation(err) {
		t.Errorf("restoring a deleted pool = %v, want %s", err, sqlstateCheckViolation)
	}

	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.DownTo(ctx, integrityGuardsMigration-1); err != nil {
		t.Fatalf("DownTo %d: %v", integrityGuardsMigration-1, err)
	}
	if n := countObjects(ctx, t, db, triggers); n != 0 {
		t.Errorf("guards after the rollback = %d, want 0", n)
	}
	if n := countObjects(ctx, t, db, constraint); n != 0 {
		t.Errorf("tenant code constraint after the rollback = %d, want 0", n)
	}
	const functions = `SELECT count(*) FROM pg_proc
	   WHERE proname IN ('refuse_resurrection', 'applications_pool_tenant_guard')`
	if n := countObjects(ctx, t, db, functions); n != 0 {
		t.Errorf("guard functions after the rollback = %d, want 0", n)
	}
}

// hasCheckViolation reports whether err is the check violation the guards raise.
func hasCheckViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == sqlstateCheckViolation
}
