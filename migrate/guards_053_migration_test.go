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
	// codeShapeMigration is the migration that gives the pool and application codes their shape.
	codeShapeMigration = 53

	badCodePool  = "Bad_Pool"
	badCodeApp   = "Bad App"
	goodCodePool = "good-pool"
	goodCodeApp  = "good-app"
	// tombstonedApp is a deleted application: its code carries its own id as a suffix.
	tombstonedApp = "00000000-0000-7000-8000-0000000000e9"

	insertShapedApp = `INSERT INTO applications (id, code, name, pool_id, deleted_at)
	   VALUES ($1::text::uuid, $2, 'A', $3::text::uuid, CASE WHEN $4 THEN now() END)`
)

// at052 returns a database migrated up to the migration before the code shapes, where a code of
// another shape can still be written.
func at052(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	t.Cleanup(cancel)
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, codeShapeMigration-1); err != nil {
		t.Fatalf("UpTo %d: %v", codeShapeMigration-1, err)
	}

	return db, ctx
}

// The migration refuses to apply over a deployment that still holds a bad code: the audit is the
// gate, and a constraint the data does not meet must fail loudly instead of being forced.
func TestCodeShapeMigration_refusesADeploymentWithABadCode(t *testing.T) {
	t.Parallel()
	db, ctx := at052(t)
	exec(ctx, t, db, insertPool, "00000000-0000-7000-8000-0000000000d2", badCodePool)

	err := upTo(ctx, t, db, codeShapeMigration)
	if err == nil || !strings.Contains(err.Error(), sqlstateCheckViolation) {
		t.Fatalf("Up over a bad code = %v, want %s", err, sqlstateCheckViolation)
	}
}

// On clean data the constraints hold the shape, leave a deleted application's tombstone alone, and
// go away on the rollback.
func TestCodeShapeMigration_holdsTheShapeAndRollsBack(t *testing.T) {
	t.Parallel()
	db, ctx := at052(t)
	const constraints = `SELECT count(*) FROM pg_constraint
	   WHERE conname IN ('user_pools_code_shape', 'applications_code_shape')`
	if n := countObjects(ctx, t, db, constraints); n != 0 {
		t.Fatalf("constraints before the migration = %d, want 0", n)
	}
	if err := upTo(ctx, t, db, codeShapeMigration); err != nil {
		t.Fatalf("Up to %d: %v", codeShapeMigration, err)
	}
	if n := countObjects(ctx, t, db, constraints); n != 2 {
		t.Errorf("constraints = %d, want 2", n)
	}

	exec(ctx, t, db, insertPool, "00000000-0000-7000-8000-0000000000d3", goodCodePool)
	// A live application, and a deleted one whose code is its own tombstone.
	exec(ctx, t, db, insertShapedApp, "00000000-0000-7000-8000-0000000000e1", goodCodeApp, defaultPoolID, false)
	exec(ctx, t, db, insertShapedApp, tombstonedApp, goodCodeApp+":"+tombstonedApp, defaultPoolID, true)

	if _, err := db.ExecContext(
		ctx, insertPool, "00000000-0000-7000-8000-0000000000d4", badCodePool,
	); !hasCheckViolation(err) {
		t.Errorf("an upper-case pool code = %v, want %s", err, sqlstateCheckViolation)
	}
	if _, err := db.ExecContext(
		ctx, insertPool, "00000000-0000-7000-8000-0000000000d5", "trailing-",
	); !hasCheckViolation(err) {
		t.Errorf("a pool code with a trailing '-' = %v, want %s", err, sqlstateCheckViolation)
	}

	if _, err := db.ExecContext(
		ctx, insertShapedApp, "00000000-0000-7000-8000-0000000000e2", badCodeApp, defaultPoolID, false,
	); !hasCheckViolation(err) {
		t.Errorf("an upper-case application code = %v, want %s", err, sqlstateCheckViolation)
	}
	// The tombstone is stripped with the row's own id: a deleted application may not smuggle a bad
	// code in behind it.
	if _, err := db.ExecContext(
		ctx, insertShapedApp, tombstonedApp, badCodeApp+":"+tombstonedApp, defaultPoolID, true,
	); !hasCheckViolation(err) {
		t.Errorf("a bad code behind a tombstone = %v, want %s", err, sqlstateCheckViolation)
	}

	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.DownTo(ctx, codeShapeMigration-1); err != nil {
		t.Fatalf("DownTo %d: %v", codeShapeMigration-1, err)
	}
	if n := countObjects(ctx, t, db, constraints); n != 0 {
		t.Errorf("constraints after the rollback = %d, want 0", n)
	}
	exec(ctx, t, db, insertPool, "00000000-0000-7000-8000-0000000000d6", badCodePool)
}
