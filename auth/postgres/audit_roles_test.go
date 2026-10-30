package postgres

import (
	"context"
	"strings"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/migrations/roles"
)

// The roles bypass row-level security: this test is about grants, and the policies
// may already be on in the shared database by the time it runs.
func TestAudit_AppendOnlyRoleCannotRewriteHistory(t *testing.T) {
	t.Parallel()
	store, tx := newTestStore(t)
	ctx := context.Background()
	app := "app_" + strings.ReplaceAll(uuid.New().String(), "-", "")[:12]
	platform := "plat_" + strings.ReplaceAll(uuid.New().String(), "-", "")[:12]

	sql, err := roles.AuditAppendOnly(app, platform)
	if err != nil {
		t.Fatalf("AuditAppendOnly: %v", err)
	}
	for _, stmt := range []string{
		`CREATE ROLE "` + app + `" NOLOGIN BYPASSRLS`, `CREATE ROLE "` + platform + `" NOLOGIN BYPASSRLS`, sql, sql, // twice: idempotent
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			t.Fatalf("setup %.40q: %v", stmt, err)
		}
	}
	if err := store.RecordAudit(ctx, auth.AuditEvent{Action: "auth.login", Outcome: auth.AuditSuccess}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}

	// Platform role may prune; the application role may not rewrite or remove.
	if _, err := tx.Exec(ctx, `SAVEPOINT s`); err != nil {
		t.Fatalf("savepoint: %v", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE "`+app+`"`); err != nil {
		t.Fatalf("set app role: %v", err)
	}
	if _, err := tx.Exec(ctx, `SELECT count(*) FROM audit_events`); err != nil {
		t.Errorf("application role cannot read audit_events: %v", err)
	}
	if _, err := tx.Exec(
		ctx,
		`INSERT INTO audit_events (pool_id, action, outcome) VALUES (gen_random_uuid(), 'x', 'success')`,
	); err != nil {
		t.Errorf("application role cannot insert audit_events: %v", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_events SET action = 'tampered'`); err == nil {
		t.Error("application role updated audit_events, want permission denied")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT s`); err != nil {
		t.Fatalf("rollback to savepoint: %v", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE "`+app+`"`); err != nil {
		t.Fatalf("set app role again: %v", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_events`); err == nil {
		t.Error("application role deleted audit_events, want permission denied")
	}
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT s`); err != nil {
		t.Fatalf("rollback to savepoint: %v", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE "`+platform+`"`); err != nil {
		t.Fatalf("set platform role: %v", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE action = 'auth.login'`); err != nil {
		t.Errorf("platform role cannot prune audit_events: %v", err)
	}
}

func TestAuditAppendOnly_RejectsAnEmptyRole(t *testing.T) {
	t.Parallel()
	if _, err := roles.AuditAppendOnly("", "p"); err == nil {
		t.Error("an empty application role was accepted")
	}
}
