package migrate_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/ralvarezdev/identity/v2/migrate"
)

const (
	auditPoolID       = "00000000-0000-7000-8000-0000000000d1"
	shapeGoodApp      = "00000000-0000-7000-8000-0000000000e0"
	goneApp           = "00000000-0000-7000-8000-0000000000e1"
	goneBadApp        = "00000000-0000-7000-8000-0000000000e2"
	shapeBadApp       = "00000000-0000-7000-8000-0000000000e3"
	insertCodedApp    = `INSERT INTO applications (id, code, name, pool_id, deleted_at) VALUES ($1::text::uuid, $2, 'A', $3::text::uuid, CASE WHEN $4 THEN now() END)`
	defaultPoolForApp = "00000000-0000-7000-8000-000000000001"
)

// The audit lists the pools and applications whose code is not of the shape the Go side requires,
// and leaves a deleted application's ':<id>' tombstone alone. It is a pre-053 audit: once the code
// shapes are in place the database refuses those rows, so the test stops at the migration before
// them to have something to list.
func TestCodeShapeAudit_listsOnlyTheCodesThatBreakTheShape(t *testing.T) {
	t.Parallel()
	db, ctx := at052(t)
	query, err := migrate.AuditQuery(migrate.AuditCodeShape)
	if err != nil {
		t.Fatalf("audit query: %v", err)
	}

	exec(ctx, t, db, insertPool, auditPoolID, "Bad_Pool")
	exec(ctx, t, db, insertCodedApp, shapeGoodApp, "good-app", defaultPoolForApp, false)
	exec(ctx, t, db, insertCodedApp, shapeBadApp, "Bad App", defaultPoolForApp, false)
	exec(ctx, t, db, insertCodedApp, goneApp, "good-app:"+goneApp, defaultPoolForApp, true)
	exec(ctx, t, db, insertCodedApp, goneBadApp, "Bad:"+goneBadApp, defaultPoolForApp, true)

	got := auditRows(ctx, t, db, query)
	want := []string{
		"application Bad:" + goneBadApp + " true", // ordered by id
		"application Bad App false",
		"pool Bad_Pool false",
	}
	if len(got) != len(want) {
		t.Fatalf("audit = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("audit[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// auditRows runs the audit and returns one "kind code deleted" line per row.
func auditRows(ctx context.Context, t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var kind, id, code string
		var deleted bool
		if err = rows.Scan(&kind, &id, &code, &deleted); err != nil {
			t.Fatalf("scan: %v", err)
		}
		line := kind + " " + code + " " + map[bool]string{true: "true", false: "false"}[deleted]
		out = append(out, line)
	}
	if err = rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	return out
}
