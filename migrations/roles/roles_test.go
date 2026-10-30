package roles_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/migrations/roles"
)

func TestAuditAppendOnly_defaultCoversTheAuditTableOnly(t *testing.T) {
	t.Parallel()
	sql, err := roles.AuditAppendOnly("app", "plat")
	if err != nil {
		t.Fatalf("AuditAppendOnly: %v", err)
	}
	if got := strings.Count(sql, `GRANT SELECT, INSERT ON "audit_events" TO "app"`); got != 1 {
		t.Errorf("app grant on audit_events appears %d times, want 1:\n%s", got, sql)
	}
	if strings.Contains(sql, "{{") {
		t.Errorf("unrendered placeholder:\n%s", sql)
	}
}

func TestAuditAppendOnly_anAreaAddsItsTables(t *testing.T) {
	t.Parallel()
	sql, err := roles.AuditAppendOnly("app", "plat", "org_audit_events")
	if err != nil {
		t.Fatalf("AuditAppendOnly: %v", err)
	}
	for _, want := range []string{
		`REVOKE UPDATE, DELETE, TRUNCATE ON "audit_events" FROM "app"`,
		`GRANT SELECT, INSERT ON "org_audit_events" TO "app"`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON "org_audit_events" TO "plat"`,
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("missing %q in:\n%s", want, sql)
		}
	}
}

func TestAuditAppendOnly_refusesAnEmptyTable(t *testing.T) {
	t.Parallel()
	if _, err := roles.AuditAppendOnly("app", "plat", ""); !errors.Is(err, roles.ErrTableName) {
		t.Errorf("err = %v, want ErrTableName", err)
	}
}
