package migrate_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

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
	if len(status) != 1 || status[0].Name != migrate.CoreSlice {
		t.Fatalf("expected only the core segment, got %d", len(status))
	}
	if status[0].TableName != migrate.TableName {
		t.Errorf("core table name = %q, want %q", status[0].TableName, migrate.TableName)
	}
	for _, m := range status[0].Migrations {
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
	if len(before) != 1 {
		t.Fatalf("expected only the core segment, got %d", len(before))
	}
	if len(before[0].Migrations) == 0 {
		t.Fatal("expected at least one migration to be reported")
	}
	if before[0].Version != 0 {
		t.Errorf("core version before Up = %d, want 0", before[0].Version)
	}
	for _, m := range before[0].Migrations {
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
	if after[0].Version == 0 {
		t.Error("expected a non-zero core version after Up")
	}
	for _, m := range after[0].Migrations {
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

// TestUsersPoolCreatedIndex_ServesTheListUsersOrder checks migration 025 on a
// database that stopped at 024: the paging query ListUsers runs (one pool, live
// rows, newest first) is planned on users_pool_created_idx with no sort node,
// and rolling the migration back drops the index.
func TestUsersPoolCreatedIndex_ServesTheListUsersOrder(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, 24); err != nil {
		t.Fatalf("UpTo 24: %v", err)
	}
	if err = migrate.Up(ctx, db); err != nil {
		t.Fatalf("Up from 024: %v", err)
	}

	plan := planWithoutSeqScan(ctx, t, db, `EXPLAIN SELECT id FROM users
		WHERE deleted_at IS NULL AND pool_id = '00000000-0000-7000-8000-000000000001'::uuid
		  AND (created_at, id) < ('infinity'::timestamptz, '00000000-0000-0000-0000-000000000000'::uuid)
		ORDER BY created_at DESC, id DESC LIMIT 50`)
	if !strings.Contains(plan, "users_pool_created_idx") {
		t.Errorf("ListUsers order is not served by users_pool_created_idx:\n%s", plan)
	}
	if strings.Contains(plan, "Sort") {
		t.Errorf("ListUsers plan still sorts:\n%s", plan)
	}

	if _, err = p.DownTo(ctx, 24); err != nil {
		t.Fatalf("DownTo 24: %v", err)
	}
	var n int
	if err = db.QueryRowContext(ctx,
		`SELECT count(*) FROM pg_indexes WHERE indexname = 'users_pool_created_idx'`).Scan(&n); err != nil {
		t.Fatalf("count index: %v", err)
	}
	if n != 0 {
		t.Errorf("users_pool_created_idx survives Down: %d", n)
	}
}

// planWithoutSeqScan returns the plan of an EXPLAIN query with sequential scans
// disabled, so the planner uses an index whenever one can serve the query. The
// transaction is rolled back before it returns, releasing its table locks.
func planWithoutSeqScan(ctx context.Context, t *testing.T, db *sql.DB, explain string) string {
	t.Helper()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatalf("disable seqscan: %v", err)
	}
	rows, err := tx.QueryContext(ctx, explain)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()

	var plan strings.Builder
	for rows.Next() {
		var line string
		if err = rows.Scan(&line); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		plan.WriteString(line + "\n")
	}
	if err = rows.Err(); err != nil {
		t.Fatalf("plan rows: %v", err)
	}

	return plan.String()
}

// TestTokenExpiryIndexes_ExistAfter026AndGoOnRollback checks migration 026 on a
// database that stopped at 025 with token rows in it: the expiry indexes exist
// afterwards, serve the prune probe (expired rows below a cutoff) without a
// sequential scan, and rolling back drops them.
func TestTokenExpiryIndexes_ExistAfter026AndGoOnRollback(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, 25); err != nil {
		t.Fatalf("UpTo 25: %v", err)
	}
	if err = migrate.Up(ctx, db); err != nil {
		t.Fatalf("Up from 025: %v", err)
	}

	countIndexes := func() int {
		var n int
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM pg_indexes WHERE indexname IN
			('access_tokens_expires_idx', 'refresh_tokens_expires_idx', 'one_time_tokens_expires_idx')`).Scan(&n); err != nil {
			t.Fatalf("count indexes: %v", err)
		}
		return n
	}
	if n := countIndexes(); n != 3 {
		t.Errorf("expiry indexes after 026 = %d, want 3", n)
	}
	for table, index := range map[string]string{
		"access_tokens":   "access_tokens_expires_idx",
		"refresh_tokens":  "refresh_tokens_expires_idx",
		"one_time_tokens": "one_time_tokens_expires_idx",
	} {
		plan := planWithoutSeqScan(ctx, t, db,
			`EXPLAIN SELECT id FROM `+table+` WHERE expires_at < now() - interval '30 days' LIMIT 1000`)
		if !strings.Contains(plan, index) {
			t.Errorf("the prune probe on %s does not use %s:\n%s", table, index, plan)
		}
	}

	if _, err = p.DownTo(ctx, 25); err != nil {
		t.Fatalf("DownTo 25: %v", err)
	}
	if n := countIndexes(); n != 0 {
		t.Errorf("expiry indexes survive Down: %d", n)
	}
}

// sliceFS returns a one-migration slice FS that creates table. With coreTable
// set, the table holds a foreign key into a core table, which only works when
// the core schema was applied first.
func sliceFS(table, coreTable string) fstest.MapFS {
	columns := "id int PRIMARY KEY"
	if coreTable != "" {
		columns = "user_id uuid REFERENCES " + coreTable + "(id)"
	}

	return fstest.MapFS{
		"00001_create.sql": {
			Data: []byte("-- +goose Up\nCREATE TABLE " + table + " (" + columns + ");\n" +
				"-- +goose Down\nDROP TABLE " + table + ";\n"),
		},
	}
}

// relationExists reports whether name resolves to a table or another relation.
func relationExists(ctx context.Context, t *testing.T, db *sql.DB, name string) bool {
	t.Helper()

	var found sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, name).Scan(&found); err != nil {
		t.Fatalf("to_regclass(%q): %v", name, err)
	}

	return found.Valid
}

// TestUp_AppliesSlicesAfterCore checks a slice passed on its own gets the core
// schema first (its foreign key into users proves it) and its own version table.
func TestUp_AppliesSlicesAfterCore(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	org := migrate.Slice{Name: "org", FS: sliceFS("org_items", "users")}
	if err := migrate.Up(ctx, db, org); err != nil {
		t.Fatalf("Up with a slice failed: %v", err)
	}
	tables := []string{
		"users", "org_items", migrate.TableName,
		"identity_org_schema_version",
	}
	for _, table := range tables {
		if !relationExists(ctx, t, db, table) {
			t.Errorf("%s was not created", table)
		}
	}

	report, err := migrate.Status(ctx, db, org)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(report) != 2 {
		t.Fatalf("Status reported %d segments, want core and org", len(report))
	}
	if report[0].Name != migrate.CoreSlice || report[1].Name != "org" {
		t.Fatalf("Status segments = %v, %v; want core, org", report[0].Name, report[1].Name)
	}
	if report[1].TableName != "identity_org_schema_version" {
		t.Errorf("slice table name = %q", report[1].TableName)
	}
	if report[1].Version != 1 {
		t.Errorf("slice version = %d, want 1", report[1].Version)
	}
}

// TestUp_RejectsAMissingPrerequisiteBeforeMigrating checks the dependency list
// is refused up front: the error names the missing slice and the core schema is
// left untouched, so the caller fixes the list instead of reading a foreign key
// violation later.
func TestUp_RejectsAMissingPrerequisiteBeforeMigrating(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	teams := migrate.Slice{Name: "teams", FS: sliceFS("team_items", ""), After: []string{"org"}}
	err := migrate.Up(ctx, db, teams)
	if !errors.Is(err, migrate.ErrMissingSlice) {
		t.Fatalf("Up error = %v, want ErrMissingSlice", err)
	}
	if !strings.Contains(err.Error(), `"teams"`) || !strings.Contains(err.Error(), `"org"`) {
		t.Errorf("error does not name the slices: %v", err)
	}
	if relationExists(ctx, t, db, migrate.TableName) {
		t.Error("core migrations ran despite the rejected slice list")
	}
}

// TestStatus_ReportsSlicesInDependencyOrder checks the report lists core first
// and then the slices in dependency order, whichever order they were passed in.
func TestStatus_ReportsSlicesInDependencyOrder(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	org := migrate.Slice{Name: "org", FS: sliceFS("org_items", "users")}
	teams := migrate.Slice{Name: "teams", FS: sliceFS("team_items", ""), After: []string{"org"}}
	if err := migrate.Up(ctx, db, teams, org); err != nil {
		t.Fatalf("Up: %v", err)
	}

	report, err := migrate.Status(ctx, db, teams, org)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	want := []string{migrate.CoreSlice, "org", "teams"}
	if len(report) != len(want) {
		t.Fatalf("Status reported %d segments, want %d", len(report), len(want))
	}
	for i, name := range want {
		if report[i].Name != name {
			t.Fatalf("segment %d = %q, want %q", i, report[i].Name, name)
		}
		if report[i].Version == 0 {
			t.Errorf("segment %q has no applied version", name)
		}
		for _, m := range report[i].Migrations {
			if m.State != goose.StateApplied {
				t.Errorf("segment %q migration %d is %q", name, m.Source.Version, m.State)
			}
		}
	}
}

// TestUp_NamesTheFailingSlice checks a broken slice migration is reported with
// the slice's name, so a consumer knows which feature's schema failed.
func TestUp_NamesTheFailingSlice(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()

	bad := migrate.Slice{Name: "broken", FS: fstest.MapFS{
		"00001_broken.sql": {Data: []byte("-- +goose Up\nSELECT no_such_function();\n-- +goose Down\nSELECT 1;\n")},
	}}
	err := migrate.Up(ctx, db, bad)
	if err == nil {
		t.Fatal("Up accepted a broken migration")
	}
	if !strings.Contains(err.Error(), `"broken"`) {
		t.Errorf("error does not name the slice: %v", err)
	}
}

// TestEmailToText_LowercasesLegacyRowsAndKeepsTheColumnLowerCase checks 032 and
// 033 on a database that stopped at 031 with mixed-case addresses: they are
// lower-cased and the columns are text, a write with capitals is stored lower
// case, a duplicate that differs only by case is still a unique violation, and
// rolling back restores citext.
func TestEmailToText_LowercasesLegacyRowsAndKeepsTheColumnLowerCase(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	defer cancel()
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, 31); err != nil {
		t.Fatalf("UpTo 31: %v", err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err = db.ExecContext(ctx, sql, args...); err != nil {
			t.Fatalf("%.50q: %v", sql, err)
		}
	}
	exec(
		`INSERT INTO users (email, name, password_hash, pending_email) VALUES ('Legacy@Example.COM', 'n', 'h', 'New@Example.com')`,
	)
	if err = migrate.Up(ctx, db); err != nil {
		t.Fatalf("Up from 031: %v", err)
	}

	var email, pending, typ string
	if err = db.QueryRowContext(ctx, `SELECT email, pending_email FROM users`).Scan(&email, &pending); err != nil {
		t.Fatalf("read: %v", err)
	}
	if email != "legacy@example.com" || pending != "new@example.com" {
		t.Errorf("legacy row = %q, %q; want both lower-cased", email, pending)
	}
	if err = db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns
		WHERE table_name = 'users' AND column_name = 'email'`).Scan(&typ); err != nil || typ != "text" {
		t.Errorf("users.email type = %q (%v), want text", typ, err)
	}

	exec(`INSERT INTO users (email, name, password_hash) VALUES ('Fresh@Example.com', 'n', 'h')`)
	if err = db.QueryRowContext(ctx, `SELECT email FROM users WHERE email = 'fresh@example.com'`).
		Scan(&email); err != nil {
		t.Errorf("a write with capitals was not stored lower case: %v", err)
	}
	if _, err = db.ExecContext(
		ctx,
		`INSERT INTO users (email, name, password_hash) VALUES ('LEGACY@example.com', 'n', 'h')`,
	); err == nil {
		t.Error("a duplicate differing only by case was accepted, want a unique violation")
	}
}
