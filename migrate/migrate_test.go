package migrate_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrate"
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

// TestDown_RollsBackLatestMigration checks Down's effect via goose's own
// version/status bookkeeping rather than asserting on specific schema
// content, so it doesn't need updating every time a new migration is added.
func TestDown_RollsBackLatestMigration(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	if err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("Up failed: %v", err)
	}
	before, err := migrate.Version(ctx, db)
	if err != nil {
		t.Fatalf("failed to get version after Up: %v", err)
	}

	if err := migrate.Down(ctx, db); err != nil {
		t.Fatalf("Down failed: %v", err)
	}
	after, err := migrate.Version(ctx, db)
	if err != nil {
		t.Fatalf("failed to get version after Down: %v", err)
	}

	if after >= before {
		t.Fatalf("expected version to decrease after Down, got %d then %d", before, after)
	}

	status, err := migrate.Status(ctx, db)
	if err != nil {
		t.Fatalf("failed to get status after Down: %v", err)
	}
	for _, m := range status {
		wantApplied := m.Source.Version <= after
		gotApplied := m.State == goose.StateApplied
		if gotApplied != wantApplied {
			t.Errorf("migration version %d: state %q, expected applied=%v", m.Source.Version, m.State, wantApplied)
		}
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

// rotatedFromIndexCount counts the indexes on refresh_tokens.rotated_from_id.
func rotatedFromIndexCount(ctx context.Context, t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM pg_index i
		  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
		 WHERE i.indrelid = 'refresh_tokens'::regclass AND a.attname = 'rotated_from_id'`).Scan(&n)
	if err != nil {
		t.Fatalf("count indexes: %v", err)
	}
	return n
}

// TestRotatedFromIndex_SingleAfterUp_FromScratchAndFrom016 checks migration 018
// leaves exactly one index on refresh_tokens.rotated_from_id, both on a fresh
// database and when upgrading a database that stopped at 016.
func TestRotatedFromIndex_SingleAfterUp_FromScratchAndFrom016(t *testing.T) {
	t.Parallel()

	t.Run("from scratch", func(t *testing.T) {
		t.Parallel()
		db := setupRawDB(t)
		ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
		defer cancel()
		if err := migrate.Up(ctx, db); err != nil {
			t.Fatalf("Up: %v", err)
		}
		if n := rotatedFromIndexCount(ctx, t, db); n != 1 {
			t.Errorf("indexes on rotated_from_id = %d, want 1", n)
		}
	})

	t.Run("from 016", func(t *testing.T) {
		t.Parallel()
		db := setupRawDB(t)
		ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
		defer cancel()
		p, err := migrate.NewProvider(db)
		if err != nil {
			t.Fatalf("provider: %v", err)
		}
		if _, err = p.UpTo(ctx, 16); err != nil {
			t.Fatalf("UpTo 16: %v", err)
		}
		if n := rotatedFromIndexCount(ctx, t, db); n != 1 {
			t.Fatalf("indexes at 016 = %d, want 1", n)
		}
		if err = migrate.Up(ctx, db); err != nil {
			t.Fatalf("Up from 016: %v", err)
		}
		if n := rotatedFromIndexCount(ctx, t, db); n != 1 {
			t.Errorf("indexes after 018 = %d, want 1", n)
		}
		// Rolling back to 017 undoes 018 and whatever came after it, which
		// restores 017's index. Down alone undoes only the latest migration,
		// which stopped being 018 the day a newer one was added.
		if _, err = p.DownTo(ctx, 17); err != nil {
			t.Fatalf("DownTo 17: %v", err)
		}
		if n := rotatedFromIndexCount(ctx, t, db); n != 2 {
			t.Errorf("indexes after Down of 018 = %d, want 2", n)
		}
	})
}
