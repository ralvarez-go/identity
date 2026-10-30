package migrate_test

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrate"
)

const (
	tenantOverPools = "00000000-0000-7000-8000-0000000000f1"
	tenantAtCeiling = "00000000-0000-7000-8000-0000000000f2"
	tenantOverApps  = "00000000-0000-7000-8000-0000000000f3"
	tenantGoneOver  = "00000000-0000-7000-8000-0000000000f4"

	atCeilingPoolA = "00000000-0000-7000-8000-0000000000f6"
	atCeilingPoolB = "00000000-0000-7000-8000-0000000000f7"
	atCeilingGone  = "00000000-0000-7000-8000-0000000000f8"
	appsPoolID     = "00000000-0000-7000-8000-0000000000f5"

	// roomyCeiling leaves room for every fixture row; the tests lower the ceiling once the rows
	// exist, because the quota triggers of migration 050 guard the insert and not the UPDATE.
	roomyCeiling = 1000
	// lowPoolsCeiling and lowAppsCeiling are the ceilings the fixtures are lowered to: under the
	// live count for the over-ceiling cases, equal to it for the at-ceiling one.
	lowPoolsCeiling = 2
	lowAppsCeiling  = 1

	insertTenant = `INSERT INTO tenants (id, code, name, max_pools, max_applications)
	   VALUES ($1::text::uuid, $2, $2, $3, $4)`
	insertPoolOf = `INSERT INTO user_pools (id, code, name, tenant_id)
	   VALUES (gen_random_uuid(), $1, $1, $2::text::uuid)`
	insertPoolOfID = `INSERT INTO user_pools (id, code, name, tenant_id)
	   VALUES ($1::text::uuid, $2, $2, $3::text::uuid)`
	insertAppOf = `INSERT INTO applications (id, code, name, pool_id, deleted_at)
	   VALUES (gen_random_uuid(), $1, $1, $2::text::uuid, CASE WHEN $3 THEN now() END)`
	setCeilings = `UPDATE tenants SET max_pools = $2, max_applications = $3 WHERE id = $1::text::uuid`
	softDelete  = `UPDATE user_pools SET deleted_at = now() WHERE id = $1::text::uuid`
	goneTenant  = `UPDATE tenants SET deleted_at = now() WHERE id = $1::text::uuid`
)

// The audit lists the live tenants whose live pools or applications already pass the ceiling their
// row declares: the measurement the DefaultTenant decision waits on. A live row at the ceiling is
// not over, a deleted pool, application or tenant is not counted, and the root tenant is exempt.
func TestTenantQuotaAudit_listsOnlyTheTenantsPastTheirCeiling(t *testing.T) {
	t.Parallel()
	db := setupRawDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), testhelper.DBOperationTimeout)
	t.Cleanup(cancel)
	if err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("Up: %v", err)
	}
	query, err := migrate.AuditQuery(migrate.AuditTenantQuota)
	if err != nil {
		t.Fatalf("audit query: %v", err)
	}

	// Over on pools: three live pools over a ceiling of two, lowered once the rows exist (the
	// quota trigger of migration 050 would refuse the third insert under a ceiling of two).
	exec(ctx, t, db, insertTenant, tenantOverPools, "over-pools", roomyCeiling, roomyCeiling)
	for i := range 3 {
		exec(ctx, t, db, insertPoolOf, fmt.Sprintf("over-pools-%d", i), tenantOverPools)
	}
	exec(ctx, t, db, setCeilings, tenantOverPools, lowPoolsCeiling, roomyCeiling)

	// At the ceiling, with a third pool deleted so the live count is what the ceiling allows and
	// the deleted row is not counted.
	exec(ctx, t, db, insertTenant, tenantAtCeiling, "at-ceiling", roomyCeiling, roomyCeiling)
	exec(ctx, t, db, insertPoolOfID, atCeilingPoolA, "at-ceiling-0", tenantAtCeiling)
	exec(ctx, t, db, insertPoolOfID, atCeilingPoolB, "at-ceiling-1", tenantAtCeiling)
	exec(ctx, t, db, insertPoolOfID, atCeilingGone, "at-ceiling-2", tenantAtCeiling)
	exec(ctx, t, db, softDelete, atCeilingGone)
	exec(ctx, t, db, setCeilings, tenantAtCeiling, lowPoolsCeiling, roomyCeiling)

	// Over on applications: two live applications in one pool over a ceiling of one, with a third
	// one deleted so the counted number proves it is left out.
	exec(ctx, t, db, insertTenant, tenantOverApps, "over-apps", roomyCeiling, roomyCeiling)
	exec(ctx, t, db, insertPoolOfID, appsPoolID, "over-apps", tenantOverApps)
	exec(ctx, t, db, insertAppOf, "over-apps-a", appsPoolID, false)
	exec(ctx, t, db, insertAppOf, "over-apps-b", appsPoolID, false)
	exec(ctx, t, db, insertAppOf, "over-apps-gone", appsPoolID, true)
	exec(ctx, t, db, setCeilings, tenantOverApps, roomyCeiling, lowAppsCeiling)

	// A deleted tenant and the root tenant are both over and both left out.
	exec(ctx, t, db, insertTenant, tenantGoneOver, "gone-over", roomyCeiling, roomyCeiling)
	for i := range 3 {
		exec(ctx, t, db, insertPoolOf, fmt.Sprintf("gone-over-%d", i), tenantGoneOver)
	}
	exec(ctx, t, db, setCeilings, tenantGoneOver, lowPoolsCeiling, lowAppsCeiling)
	exec(ctx, t, db, goneTenant, tenantGoneOver)
	for i := range 3 {
		exec(ctx, t, db, insertPoolOf, fmt.Sprintf("root-over-%d", i), rootTenantID)
	}
	exec(ctx, t, db, setCeilings, rootTenantID, lowPoolsCeiling, lowAppsCeiling)

	got := quotaAuditRows(ctx, t, db, query)
	want := []string{
		"applications over-apps 2 1",
		"pools over-pools 3 2",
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

// quotaAuditRows runs the audit and returns one "kind code live ceiling" line per row.
func quotaAuditRows(ctx context.Context, t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var (
			kind, id, code string
			live, ceiling  int64
		)
		if err = rows.Scan(&kind, &id, &code, &live, &ceiling); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out = append(out, kind+" "+code+" "+strconv.FormatInt(live, 10)+" "+strconv.FormatInt(ceiling, 10))
	}
	if err = rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	return out
}
