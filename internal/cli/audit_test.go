package cli_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
)

const insertBadPool = `INSERT INTO user_pools (id, code, name) VALUES (gen_random_uuid(), $1, $1)`

func TestAudit_requiresADSNAndAKnownQuery(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "audit", "code-shape"); err == nil {
		t.Error("an audit without --dsn passed")
	}
	if _, err := run(t, "audit", "no-such-audit", "--dsn", "postgres://invalid"); err == nil {
		t.Error("an unknown audit passed")
	}
}

//nolint:paralleltest // it starts a database
func TestAudit_printsTheRowsOfAMigratedDeployment(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ctx := t.Context()
	dsn := pool.Config().ConnString()

	out, err := run(t, "audit", "code-shape", "--dsn", dsn)
	if err != nil || !strings.Contains(out, "KIND") || !strings.Contains(out, "0 row(s)") {
		t.Fatalf("code-shape on a clean deployment: err = %v, out:\n%s", err, out)
	}

	// The code shapes (migration 053) are on, and the audit exists for the deployment that has not
	// applied them yet: drop the constraint to have a row to list.
	if _, err = pool.Exec(ctx, `ALTER TABLE user_pools DROP CONSTRAINT user_pools_code_shape`); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, insertBadPool, "Bad_Pool"); err != nil {
		t.Fatal(err)
	}
	out, err = run(t, "audit", "code-shape", "--dsn", dsn)
	if err != nil || !strings.Contains(out, "Bad_Pool") || !strings.Contains(out, "1 row(s)") {
		t.Fatalf("code-shape with a bad code: err = %v, out:\n%s", err, out)
	}

	for _, code := range []string{"clean-1", "clean-2", "clean-3"} {
		if _, err = pool.Exec(ctx, insertBadPool, code); err != nil {
			t.Fatal(err)
		}
	}
	// The ceiling is lowered once the rows exist: the quota triggers guard the insert, and this is
	// the case the audit exists for.
	if _, err = pool.Exec(ctx, `UPDATE tenants SET max_pools = 2 WHERE code = 'default'`); err != nil {
		t.Fatal(err)
	}
	out, err = run(t, "audit", "tenant-quota", "--dsn", dsn)
	if err != nil || !strings.Contains(out, "CEILING") || !strings.Contains(out, "1 row(s)") ||
		!regexp.MustCompile(`(?m)^pools\s+\S+\s+default\s+5\s+2$`).MatchString(out) {
		t.Fatalf("tenant-quota over the ceiling: err = %v, out:\n%s", err, out)
	}
}

// The audits read every tenant and pool, so a role the policies apply to would return a clean
// result that only means the rows were filtered: the command refuses it instead.
//
//nolint:paralleltest // it starts a database
func TestAudit_refusesARoleThePoliciesApplyTo(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ctx := t.Context()
	if _, err = pool.Exec(ctx, `CREATE ROLE audit_app LOGIN PASSWORD 'audit_app_pw'`); err != nil {
		t.Fatal(err)
	}
	cfg, err := url.Parse(pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	cfg.User = url.UserPassword("audit_app", "audit_app_pw")

	if _, err = run(t, "audit", "tenant-quota", "--dsn", cfg.String()); err == nil ||
		!strings.Contains(err.Error(), "BYPASSRLS") {
		t.Fatalf("audit as a role the policies apply to: err = %v, want a BYPASSRLS refusal", err)
	}
}
