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
	// codeShapeConstraints is how many CHECKs the migration adds and the rollback removes.
	codeShapeConstraints = 2

	badCodePool     = "Bad_Pool"
	badCodeApp      = "Bad App"
	badCodeTrail    = "trailing-"
	goodCodePool    = "good-pool"
	goodCodeApp     = "good-app"
	insertShapedApp = `INSERT INTO applications (id, code, name, pool_id, deleted_at)
	   VALUES ($1::text::uuid, $2, 'A', $3::text::uuid, CASE WHEN $4 THEN now() END)`

	badPoolID       = "00000000-0000-7000-8000-0000000000d2"
	goodPoolID      = "00000000-0000-7000-8000-0000000000d3"
	upperPoolID     = "00000000-0000-7000-8000-0000000000d4"
	trailingPoolID  = "00000000-0000-7000-8000-0000000000d5"
	restoredPoolID  = "00000000-0000-7000-8000-0000000000d6"
	liveAppID       = "00000000-0000-7000-8000-0000000000e1"
	badAppID        = "00000000-0000-7000-8000-0000000000e2"
	tombstonedAppID = "00000000-0000-7000-8000-0000000000e9"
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
	exec(ctx, t, db, insertPool, badPoolID, badCodePool)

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
	if n := countObjects(ctx, t, db, constraints); n != codeShapeConstraints {
		t.Errorf("constraints = %d, want %d", n, codeShapeConstraints)
	}

	exec(ctx, t, db, insertPool, goodPoolID, goodCodePool)
	// A live application, and a deleted one whose code is its own tombstone.
	exec(ctx, t, db, insertShapedApp, liveAppID, goodCodeApp, defaultPoolID, false)
	exec(ctx, t, db, insertShapedApp, tombstonedAppID, goodCodeApp+":"+tombstonedAppID, defaultPoolID, true)

	if _, err := db.ExecContext(
		ctx, insertPool, upperPoolID, badCodePool,
	); !hasCheckViolation(err) {
		t.Errorf("an upper-case pool code = %v, want %s", err, sqlstateCheckViolation)
	}
	if _, err := db.ExecContext(
		ctx, insertPool, trailingPoolID, badCodeTrail,
	); !hasCheckViolation(err) {
		t.Errorf("a pool code with a trailing '-' = %v, want %s", err, sqlstateCheckViolation)
	}

	if _, err := db.ExecContext(
		ctx, insertShapedApp, badAppID, badCodeApp, defaultPoolID, false,
	); !hasCheckViolation(err) {
		t.Errorf("an upper-case application code = %v, want %s", err, sqlstateCheckViolation)
	}
	// The tombstone is stripped with the row's own id: a deleted application may not smuggle a bad
	// code in behind it.
	if _, err := db.ExecContext(
		ctx, insertShapedApp, tombstonedAppID, badCodeApp+":"+tombstonedAppID, defaultPoolID, true,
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
	exec(ctx, t, db, insertPool, restoredPoolID, badCodePool)
}
