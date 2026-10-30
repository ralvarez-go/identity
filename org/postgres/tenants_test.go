package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	renameSQL       = `UPDATE user_pools SET name = $2 WHERE id = $1::text::uuid`
	retenantSQL     = `UPDATE user_pools SET tenant_id = $2::text::uuid WHERE id = $1::text::uuid`
	suspendSQL      = `UPDATE user_pools SET suspended_at = now(), suspended_reason = 'x' WHERE id = $1::text::uuid`
	newTenantSQL    = `INSERT INTO tenants (id, code, name) VALUES ($1::text::uuid, $1::text, 'T')`
	newTenantPool   = `INSERT INTO user_pools (id, code, name, tenant_id) VALUES ($1::text::uuid, $1::text, 'P', $2::text::uuid)`
	tenantOfSQL     = `SELECT tenant_id::text FROM user_pools WHERE id = $1::text::uuid`
	setTenantSQL    = `SELECT set_config('app.tenant_id', $1, true)`
	setPoolSQL      = `SELECT set_config('app.pool_id', $1, true)`
	poolsOfTenant   = `SELECT coalesce(admin_pool_id::text, ''), coalesce(default_pool_id::text, '') FROM tenants WHERE id = $1::text::uuid`
	tenantExistsSQL = `SELECT count(*) FROM tenants WHERE id = $1::text::uuid`
	// concurrentPrefix keeps a code of this test within the 63 characters the code shape allows
	// (migration 053) while staying unique per run.
	concurrentPrefix = "conc-"
)

func TestTenants_theMigrationSeedsTheRootAndDefaultTenants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, id := range []string{org.DefaultTenantID, org.RootTenantID} {
		var n int
		if err := testPool.QueryRow(ctx, tenantExistsSQL, id).Scan(&n); err != nil || n != 1 {
			t.Errorf("tenant %s: count = %d, %v; want it seeded", id, n, err)
		}
	}
	var admin, def string
	if err := testPool.QueryRow(ctx, poolsOfTenant, org.DefaultTenantID).Scan(&admin, &def); err != nil ||
		admin != scope.DefaultPoolID || def != scope.DefaultPoolID {
		t.Errorf("default tenant pools = %q, %q (%v); want the historical default pool", admin, def, err)
	}
	var tenant string
	if err := testPool.QueryRow(ctx, tenantOfSQL, scope.DefaultPoolID).
		Scan(&tenant); err != nil ||
		tenant != org.DefaultTenantID {
		t.Errorf("the default pool belongs to %q (%v), want the default tenant", tenant, err)
	}
}

// A pool created without naming a tenant joins the default tenant, so the code that
// predates tenants keeps working until the use cases pass one.
func TestTenants_aPoolWithoutATenantJoinsTheDefaultOne(t *testing.T) {
	t.Parallel()
	pool := testhelper.NewPool(t, testPool)
	var tenant string
	if err := testPool.QueryRow(t.Context(), tenantOfSQL, pool).
		Scan(&tenant); err != nil ||
		tenant != org.DefaultTenantID {
		t.Errorf("new pool belongs to %q (%v), want the default tenant", tenant, err)
	}
}

// R1 of ADR 0009: a pool's tenant never changes, for anybody.
func TestTenants_aPoolNeverChangesTenant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	other := uuid.New().String()
	if _, err := testPool.Exec(ctx, newTenantSQL, other); err != nil {
		t.Fatal(err)
	}
	pool := testhelper.NewPool(t, testPool)
	if _, err := testPool.Exec(ctx, retenantSQL, pool, other); err == nil {
		t.Error("a superuser moved a pool to another tenant, want it refused")
	}
}

// The pools a tenant names must belong to it (composite foreign keys).
func TestTenants_theAdminAndDefaultPoolBelongToTheTenant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mine, theirs := uuid.New().String(), uuid.New().String()
	for _, id := range []string{mine, theirs} {
		if _, err := testPool.Exec(ctx, newTenantSQL, id); err != nil {
			t.Fatal(err)
		}
	}
	poolOfMine := uuid.New().String()
	if _, err := testPool.Exec(ctx, newTenantPool, poolOfMine, mine); err != nil {
		t.Fatal(err)
	}
	if _, err := testPool.Exec(
		ctx,
		`UPDATE tenants SET admin_pool_id = $2::text::uuid WHERE id = $1::text::uuid`,
		mine,
		poolOfMine,
	); err != nil {
		t.Errorf("a tenant cannot name its own pool: %v", err)
	}
	if _, err := testPool.Exec(
		ctx,
		`UPDATE tenants SET default_pool_id = $2::text::uuid WHERE id = $1::text::uuid`,
		theirs,
		poolOfMine,
	); err == nil {
		t.Error("a tenant named another tenant's pool as its default pool, want the foreign key to refuse it")
	}
}

// inTx runs fn in a transaction of the application role with the pool and tenant settings.
func asApp(
	ctx context.Context,
	t *testing.T,
	pool *pgxpool.Pool,
	poolID, tenantID string,
	stmt string,
	args ...any,
) error {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, setPoolSQL, poolID); err != nil {
		t.Fatal(err)
	}
	if tenantID != "" {
		if _, err = tx.Exec(ctx, setTenantSQL, tenantID); err != nil {
			t.Fatal(err)
		}
	}
	_, err = tx.Exec(ctx, stmt, args...)

	return err //nolint:wrapcheck // the test inspects the error
}

// ADR 0009, decision 13: a connection whose tenant setting matches the pool's tenant may rename
// the pool; the suspension stays the platform's.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestTenants_theGuardLetsTheTenantRenameButNotSuspend(t *testing.T) {
	ctx := context.Background()
	restricted := testhelper.RestrictedPool(t, testPool)
	pool := testhelper.NewPool(t, testPool) // belongs to the default tenant

	if err := asApp(ctx, t, restricted, pool, "", renameSQL, pool, "no tenant setting"); err == nil {
		t.Error("a connection with no tenant setting renamed the pool, want the guard to refuse it")
	}
	if err := asApp(ctx, t, restricted, pool, org.RootTenantID, renameSQL, pool, "another tenant"); err == nil {
		t.Error("another tenant's connection renamed the pool, want the guard to refuse it")
	}
	if err := asApp(ctx, t, restricted, pool, org.DefaultTenantID, renameSQL, pool, "its own tenant"); err != nil {
		t.Errorf("the pool's own tenant could not rename it: %v", err)
	}
	if err := asApp(ctx, t, restricted, pool, org.DefaultTenantID, suspendSQL, pool); err == nil {
		t.Error("the pool's own tenant suspended it, want the suspension to stay with the platform")
	}
}

// A tenant never passes its pool ceiling, however many creations race: the create use case holds
// the tenant row lock and counts inside the same transaction (ADR 0009).
//
//nolint:paralleltest // it commits rows and cleans them up explicitly
func TestTenants_concurrentCreationsStopAtTheCeiling(t *testing.T) {
	const (
		ceiling  = 5
		attempts = 20
		room     = ceiling - 2 // the two pools every tenant is born with
	)

	ctx := context.Background()
	store := NewStore(testPool)
	id, tenantCode := uuid.New().String(), concurrentPrefix+uuid.New().String()
	if _, err := store.CreateTenant(ctx, org.Tenant{
		ID: id, Code: tenantCode, Name: "Concurrent", MaxPools: ceiling,
		MaxApplications: org.DefaultMaxApplications,
	}); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	t.Cleanup(func() { cleanupTenant(t, id) })

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		created  int
		refusals int
	)
	for range attempts {
		wg.Go(func() {
			_, err := store.CreatePool(ctx, org.Pool{
				ID: uuid.New().String(), Code: concurrentPrefix + uuid.New().String(),
				Name: "Concurrent pool", TenantID: id,
			})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				created++
			case errors.Is(err, org.ErrTenantQuotaExceeded):
				refusals++
			default:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()

	if created != room || refusals != attempts-room {
		t.Errorf("created %d pools and refused %d, want %d and %d", created, refusals, room, attempts-room)
	}
}

// cleanupTenant hard-deletes a tenant a committed test created.
func cleanupTenant(t *testing.T, id string) {
	t.Helper()
	ctx := context.Background()
	tx, err := testPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	statements := []string{
		`UPDATE tenants SET admin_pool_id = NULL, default_pool_id = NULL WHERE id = $1::text::uuid`,
		`DELETE FROM applications WHERE pool_id IN (SELECT id FROM user_pools WHERE tenant_id = $1::text::uuid)`,
		`DELETE FROM user_pools WHERE tenant_id = $1::text::uuid`,
		`DELETE FROM tenants WHERE id = $1::text::uuid`,
	}
	for _, stmt := range statements {
		if _, err = tx.Exec(ctx, stmt, id); err != nil {
			t.Fatalf("cleanup tenant: %v", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
