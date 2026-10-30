package rls_test

import (
	"context"
	_ "embed" // the legacy script is a fixture
	"regexp"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrations/rls"
	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// tableStateSQL reads the two flags row-level security keeps in the catalog.
	tableStateSQL = `SELECT relrowsecurity, relforcerowsecurity FROM pg_class
	   WHERE relname = $1 AND relnamespace = current_schema()::regnamespace`
	policyCountSQL = `SELECT count(*) FROM pg_policies WHERE policyname IN ('pool_isolation', 'tenant_isolation')`
	// fakeTable is the table of the test area standing in for an opt-in slice.
	fakeTable = "fake_slice_things"
	fakeSetup = `CREATE TABLE ` + fakeTable + ` (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), pool_id uuid NOT NULL)`
)

// legacyEnable is the script before FORCE and repeatability: ENABLE only, and a
// CREATE POLICY with no DROP before it. A deployment that applied it must
// converge to the new state when it applies the new one.
//
//go:embed testdata/enable_v1_enable_only.sql
var legacyEnable string

// fakeArea is what an opt-in slice would ship: its tables and the SQL for them.
var fakeArea = rls.Area{
	Name:   "fake",
	Tables: []string{fakeTable},
	EnableSQL: `ALTER TABLE ` + fakeTable + ` ENABLE ROW LEVEL SECURITY;
ALTER TABLE ` + fakeTable + ` FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON ` + fakeTable + `;
CREATE POLICY pool_isolation ON ` + fakeTable + `
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);
`,
	DisableSQL: `DROP POLICY IF EXISTS pool_isolation ON ` + fakeTable + `;
ALTER TABLE ` + fakeTable + ` NO FORCE ROW LEVEL SECURITY;
ALTER TABLE ` + fakeTable + ` DISABLE ROW LEVEL SECURITY;
`,
}

// tableState returns relrowsecurity and relforcerowsecurity of table.
func tableState(ctx context.Context, t *testing.T, tx pgx.Tx, table string) (enabled, forced bool) {
	t.Helper()
	if err := tx.QueryRow(ctx, tableStateSQL, table).Scan(&enabled, &forced); err != nil {
		t.Fatalf("state of %s: %v", table, err)
	}

	return enabled, forced
}

// requireState fails for every table that is not in the wanted state.
func requireState(ctx context.Context, t *testing.T, tx pgx.Tx, tables []string, wantEnabled, wantForced bool) {
	t.Helper()
	for _, table := range tables {
		enabled, forced := tableState(ctx, t, tx, table)
		if enabled != wantEnabled || forced != wantForced {
			t.Errorf("%s: enabled=%v forced=%v, want enabled=%v forced=%v",
				table, enabled, forced, wantEnabled, wantForced)
		}
	}
}

func requirePolicies(ctx context.Context, t *testing.T, tx pgx.Tx, want int) {
	t.Helper()
	var n int
	if err := tx.QueryRow(ctx, policyCountSQL).Scan(&n); err != nil {
		t.Fatalf("count policies: %v", err)
	}
	if n != want {
		t.Errorf("pool_isolation policies = %d, want %d", n, want)
	}
}

// tablesOf extracts the tables a script puts a policy on.
func tablesOf(sql string) []string {
	out := make([]string, 0, len(covered))
	for _, m := range regexp.MustCompile(`CREATE POLICY (?:pool|tenant)_isolation ON (\w+)`).FindAllStringSubmatch(sql, -1) {
		out = append(out, m[1])
	}

	return out
}

func TestCore_listsEveryTableItsSQLProtects(t *testing.T) {
	t.Parallel()
	got := slices.Clone(rls.Core.Tables)
	want := tablesOf(rls.Core.EnableSQL)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("Core.Tables = %v, the SQL protects %v", got, want)
	}
	if !slices.Equal(tablesOf(rls.Core.EnableSQL), tablesOf(rls.Core.DisableSQL+rls.Core.EnableSQL)) {
		t.Error("Disable names a table Enable does not")
	}
	if len(rls.Core.Tables) != len(covered) {
		t.Errorf("Core has %d tables, the isolation test covers %d", len(rls.Core.Tables), len(covered))
	}
}

func TestEnable_defaultIsTheCoreArea(t *testing.T) {
	t.Parallel()
	if rls.Enable() != rls.Enable(rls.Core) || rls.Disable() != rls.Disable(rls.Core) {
		t.Error("with no areas, Enable and Disable must be the core area, unchanged")
	}
}

// TestEnable_forcesEveryTable: ENABLE alone exempts the table owner; FORCE does not.
//
//nolint:paralleltest // it alters the tables the other tests alter
func TestEnable_forcesEveryTable(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	requireState(ctx, t, tx, covered, true, true)
	requirePolicies(ctx, t, tx, len(covered))
}

// TestEnable_isRepeatable: running the script twice must not fail on the policies.
//
//nolint:paralleltest // it alters the tables the other tests alter
func TestEnable_isRepeatable(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	mustExec(ctx, t, tx, rls.Enable())
	requireState(ctx, t, tx, covered, true, true)
	requirePolicies(ctx, t, tx, len(covered))
}

// TestEnable_convergesFromTheEnableOnlyScript: a deployment that applied the
// previous script gets FORCE, and the same single policy per table, with no error.
//
//nolint:paralleltest // it alters the tables the other tests alter
func TestEnable_convergesFromTheEnableOnlyScript(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, legacyEnable)
	// The old script predates application_hosts (042) and tenants (048), so it left those tables alone.
	requireState(
		ctx,
		t,
		tx,
		slices.DeleteFunc(slices.Clone(covered), func(s string) bool { return s == openRead || s == tenantsTable }),
		true,
		false,
	)

	mustExec(ctx, t, tx, rls.Enable())
	requireState(ctx, t, tx, covered, true, true)
	requirePolicies(ctx, t, tx, len(covered))
}

// TestDisable_afterEnableLeavesACleanState: no policy, no row security, no force.
//
//nolint:paralleltest // it alters the tables the other tests alter
func TestDisable_afterEnableLeavesACleanState(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	mustExec(ctx, t, tx, rls.Disable())
	requireState(ctx, t, tx, covered, false, false)
	requirePolicies(ctx, t, tx, 0)
	mustExec(ctx, t, tx, rls.Disable()) // and it stays repeatable
}

// TestEnable_composesTheAreasItIsGiven: a fake opt-in area adds its table to the
// result, and the core alone leaves that table alone.
//
//nolint:paralleltest // it alters the tables the other tests alter
func TestEnable_composesTheAreasItIsGiven(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, fakeSetup)

	mustExec(ctx, t, tx, rls.Enable())
	requireState(ctx, t, tx, []string{fakeTable}, false, false)

	mustExec(ctx, t, tx, rls.Enable(rls.Core, fakeArea))
	mustExec(ctx, t, tx, rls.Enable(rls.Core, fakeArea))
	requireState(ctx, t, tx, []string{fakeTable}, true, true)
	requireState(ctx, t, tx, covered, true, true)
	requirePolicies(ctx, t, tx, len(covered)+1)

	mustExec(ctx, t, tx, rls.Disable(rls.Core, fakeArea))
	requireState(ctx, t, tx, append([]string{fakeTable}, covered...), false, false)
	requirePolicies(ctx, t, tx, 0)

	if got := rls.TableNames(rls.Core, fakeArea); !slices.Contains(got, fakeTable) ||
		len(got) != len(covered)+1 {
		t.Errorf("TableNames = %v, want the core tables and %s", got, fakeTable)
	}
}

// TestForce_bindsTheTableOwner proves what FORCE changes for a role that owns
// the tables and is neither a superuser nor BYPASSRLS: with ENABLE only it reads
// every row, with FORCE it is held to the policy like anyone else.
//
//nolint:paralleltest // it alters the tables the other tests alter
func TestForce_bindsTheTableOwner(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, `CREATE ROLE rls_owner NOLOGIN`)
	mustExec(ctx, t, tx, `ALTER TABLE users OWNER TO rls_owner`)
	seed(ctx, t, tx)

	countUsers := func() int {
		mustExec(ctx, t, tx, `SET LOCAL ROLE rls_owner`)
		defer mustExec(ctx, t, tx, `RESET ROLE`)
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
			t.Fatalf("count users as owner: %v", err)
		}

		return n
	}

	mustExec(ctx, t, tx, legacyEnable)
	if n := countUsers(); n < 2 {
		t.Fatalf("owner under ENABLE sees %d users, want every row (the exemption FORCE removes)", n)
	}
	mustExec(ctx, t, tx, rls.Enable())
	if n := countUsers(); n != 0 {
		t.Errorf("owner under FORCE with no pool sees %d users, want 0", n)
	}
	mustExec(ctx, t, tx, `SELECT set_config('app.pool_id', $1, true)`, scope.DefaultPoolID)
	if n := countUsers(); n != 1 {
		t.Errorf("owner under FORCE in the default pool sees %d users, want its 1", n)
	}
}

func TestEnable_everyStatementIsRepeatable(t *testing.T) {
	t.Parallel()
	sql := rls.Enable()
	drops := regexp.MustCompile(`(?m)^DROP POLICY IF EXISTS \w+ ON`)
	creates := regexp.MustCompile(`(?m)^CREATE POLICY`)
	if got, want := len(drops.FindAllString(sql, -1)), len(creates.FindAllString(sql, -1)); got != want {
		t.Errorf("%d DROP POLICY IF EXISTS for %d CREATE POLICY: each create needs its drop", got, want)
	}
}
