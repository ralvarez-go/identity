package migrate_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/ralvarezdev/identity/internal/testhelper"
	"github.com/ralvarezdev/identity/migrate"
)

func setupRawDB(t *testing.T) *sql.DB {
	t.Helper()

	db, cleanup, err := testhelper.StartRawPostgres()
	if err != nil {
		t.Fatalf("failed to start postgres container: %v", err)
	}
	t.Cleanup(cleanup)

	return db
}

func TestUp_Idempotent(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	if err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("first Up failed: %v", err)
	}
	v1, err := migrate.Version(ctx, db)
	if err != nil {
		t.Fatalf("failed to get version after first Up: %v", err)
	}
	if v1 == 0 {
		t.Fatal("expected non-zero version after Up")
	}

	if err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("second Up failed: %v", err)
	}
	v2, err := migrate.Version(ctx, db)
	if err != nil {
		t.Fatalf("failed to get version after second Up: %v", err)
	}

	if v1 != v2 {
		t.Errorf("expected version unchanged on re-run, got %d then %d", v1, v2)
	}
}

func TestDown_RollsBackLatestMigration(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	if err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("Up failed: %v", err)
	}
	if got := columnType(t, ctx, db, "users", "email"); got != "citext" {
		t.Fatalf("expected users.email to be citext after Up, got %q", got)
	}

	if err := migrate.Down(ctx, db); err != nil {
		t.Fatalf("Down failed: %v", err)
	}

	if got := columnType(t, ctx, db, "users", "email"); got != "text" {
		t.Errorf("expected users.email to revert to text after Down, got %q", got)
	}
}

func TestVersion_ZeroBeforeMigrations(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	v, err := migrate.Version(ctx, db)
	if err != nil {
		t.Fatalf("failed to get version: %v", err)
	}
	if v != 0 {
		t.Errorf("expected version 0 before any migration, got %d", v)
	}
}

func TestStatus_PendingThenApplied(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	before, err := migrate.Status(ctx, db)
	if err != nil {
		t.Fatalf("failed to get status before Up: %v", err)
	}
	if len(before) == 0 {
		t.Fatal("expected at least one migration to be reported")
	}
	for _, m := range before {
		if m.State != goose.StatePending {
			t.Errorf("expected all migrations pending before Up, got %q", m.State)
		}
	}

	if err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("Up failed: %v", err)
	}

	after, err := migrate.Status(ctx, db)
	if err != nil {
		t.Fatalf("failed to get status after Up: %v", err)
	}
	for _, m := range after {
		if m.State != goose.StateApplied {
			t.Errorf("expected all migrations applied after Up, got %q", m.State)
		}
	}
}

//nolint:revive // t before ctx matches this file's other test helpers
func tableExists(t *testing.T, ctx context.Context, db *sql.DB, name string) bool {
	t.Helper()

	const query = `SELECT EXISTS (
		SELECT 1 FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name = $1
	)`

	var exists bool
	if err := db.QueryRowContext(ctx, query, name).Scan(&exists); err != nil {
		t.Fatalf("failed to check existence of table %q: %v", name, err)
	}
	return exists
}

//nolint:revive // t before ctx matches this file's other test helpers
func columnType(t *testing.T, ctx context.Context, db *sql.DB, table, column string) string {
	t.Helper()

	const query = `SELECT udt_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2`

	var udtName string
	if err := db.QueryRowContext(ctx, query, table, column).Scan(&udtName); err != nil {
		t.Fatalf("failed to check type of column %q.%q: %v", table, column, err)
	}
	return udtName
}
