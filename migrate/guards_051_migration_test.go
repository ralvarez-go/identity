package migrate_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrate"
)

// platformAndAuditGuardsMigration is the migration that guards is_root, the audit trail and the
// suspension reason.
const platformAndAuditGuardsMigration = 51

// at050 returns a database migrated up to the migration before the platform and audit guards.
func at050(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	t.Cleanup(cancel)
	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.UpTo(ctx, platformAndAuditGuardsMigration-1); err != nil {
		t.Fatalf("UpTo %d: %v", platformAndAuditGuardsMigration-1, err)
	}

	return db, ctx
}

func TestPlatformAndAuditGuardsMigration_createsThemAndRollsBack(t *testing.T) {
	t.Parallel()
	db, ctx := at050(t)

	const triggers = `SELECT count(*) FROM pg_trigger
	   WHERE tgname IN ('applications_root', 'audit_events_append_only', 'audit_events_no_truncate')
	     AND NOT tgisinternal`
	if n := countObjects(ctx, t, db, triggers); n != 0 {
		t.Fatalf("guards before the migration = %d, want 0", n)
	}
	if err := upTo(ctx, t, db, platformAndAuditGuardsMigration); err != nil {
		t.Fatalf("Up to %d: %v", platformAndAuditGuardsMigration, err)
	}
	if n := countObjects(ctx, t, db, triggers); n != 3 {
		t.Errorf("guards = %d, want 3", n)
	}

	const constraint = `SELECT count(*) FROM pg_constraint
	   WHERE conname = 'user_pools_suspension_reason_not_blank'`
	if n := countObjects(ctx, t, db, constraint); n != 1 {
		t.Errorf("suspension reason constraint = %d, want 1", n)
	}

	// The platform keeps the trail: a superuser deletes from it after the triggers exist.
	exec(ctx, t, db, `INSERT INTO audit_events (action, outcome) VALUES ('migration.test', 'success')`)
	exec(ctx, t, db, `DELETE FROM audit_events WHERE action = 'migration.test'`)

	p, err := migrate.NewProvider(db)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err = p.DownTo(ctx, platformAndAuditGuardsMigration-1); err != nil {
		t.Fatalf("DownTo %d: %v", platformAndAuditGuardsMigration-1, err)
	}
	if n := countObjects(ctx, t, db, triggers); n != 0 {
		t.Errorf("guards after the rollback = %d, want 0", n)
	}
	if n := countObjects(ctx, t, db, constraint); n != 0 {
		t.Errorf("suspension reason constraint after the rollback = %d, want 0", n)
	}
	const functions = `SELECT count(*) FROM pg_proc
	   WHERE proname IN ('applications_root_guard', 'audit_events_append_only_guard')`
	if n := countObjects(ctx, t, db, functions); n != 0 {
		t.Errorf("guard functions after the rollback = %d, want 0", n)
	}
}
