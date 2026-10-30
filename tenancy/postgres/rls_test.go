package postgres

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_TenantsSeeOnlyTheirOwnPool(t *testing.T) {
	ctx := t.Context()
	pool := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
	appA, appB := testhelper.NewApplication(t, testPool, poolA), testhelper.NewApplication(t, testPool, poolB)
	userA, userB := testhelper.NewUser(t, testPool, poolA), testhelper.NewUser(t, testPool, poolB)
	a := scope.WithPool(ctx, poolA)
	store := NewStore(pool, WithRowLevelSecurity())
	page := tenancy.Page{Limit: 50}

	if _, err := store.GetPool(a, poolA); err != nil {
		t.Errorf("GetPool of the own pool: %v", err)
	}
	if _, err := store.GetPool(a, poolB); !errors.Is(err, tenancy.ErrPoolNotFound) {
		t.Errorf("GetPool of another pool = %v, want tenancy.ErrPoolNotFound", err)
	}
	if got, err := store.ListPools(a, page); err != nil || len(got) != 1 || got[0].ID != poolA {
		t.Errorf("ListPools = %+v, %v; want only the own pool", got, err)
	}
	if _, err := store.GetApplication(a, appA); err != nil {
		t.Errorf("GetApplication of the own pool: %v", err)
	}
	if _, err := store.GetApplication(a, appB); !errors.Is(err, tenancy.ErrApplicationNotFound) {
		t.Errorf("GetApplication of another pool = %v, want tenancy.ErrApplicationNotFound", err)
	}
	if got, err := store.ListApplications(a, page); err != nil || len(got) != 1 || got[0].ID != appA {
		t.Errorf("ListApplications = %+v, %v; want only the own pool's", got, err)
	}

	// Administration across pools is a platform operation; the application role cannot do it.
	id := uuid.New().String()
	if _, err := store.CreateApplication(
		a,
		tenancy.Application{ID: id, Code: id, Name: id, PoolID: poolB},
	); err == nil {
		t.Error("an application was created in another pool, want the policy to refuse it")
	}
	if _, err := store.CreatePool(a, tenancy.Pool{ID: id, Code: id, Name: id}); err == nil {
		t.Error("a pool was created by the application role, want the policy to refuse it")
	}
	if err := store.RepointApplication(a, appA, poolB); err == nil {
		t.Error("an application was moved to another pool, want the policy to refuse it")
	}
	if got, err := store.GetApplication(a, appA); err != nil || got.PoolID != poolA {
		t.Errorf("the application left its pool: %+v, %v", got, err)
	}

	// A membership needs a user and an application the pool can both see.
	if _, err := store.Grant(a, userA, appA, userA); err != nil {
		t.Errorf("Grant inside the pool: %v", err)
	}
	if _, err := store.Grant(a, userB, appA, userA); err == nil {
		t.Error("another pool's user was given a membership, want the policy to refuse it")
	}
	if _, err := NewStore(pool).GetPool(a, poolA); !errors.Is(err, tenancy.ErrPoolNotFound) {
		t.Errorf("a store that sets no pool read a pool = %v, want tenancy.ErrPoolNotFound (fail closed)", err)
	}
}

// TestRowLevelSecurity_PlatformRoleAdministersPools proves the other half of the
// policies: the role that bypasses them. The test above shows what the
// application role cannot do; without this one, an operator would have no
// connection to administer a deployment with. The platform store is built with
// no row-level-security option on purpose: it needs no app.pool_id because the
// role is exempt.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_PlatformRoleAdministersPools(t *testing.T) {
	ctx := t.Context()
	platform := testhelper.PlatformPool(t, testPool)
	poolA := testhelper.NewPool(t, testPool)
	appA := testhelper.NewApplication(t, testPool, poolA)
	store := NewStore(platform)
	page := tenancy.Page{Limit: 100}

	// Every pool, including other tenants' and the default one.
	pools, err := store.ListPools(ctx, page)
	if err != nil {
		t.Fatalf("ListPools as the platform role: %v", err)
	}
	seen := map[string]bool{}
	for _, p := range pools {
		seen[p.ID] = true
	}
	for _, id := range []string{scope.DefaultPoolID, poolA} {
		if !seen[id] {
			t.Errorf("ListPools (%d pools) is missing %s", len(pools), id)
		}
	}

	// Create a pool and read another tenant's application.
	id := uuid.New().String()
	created, err := store.CreatePool(ctx, tenancy.Pool{ID: id, Code: id, Name: id})
	if err != nil || created.ID != id {
		t.Fatalf("CreatePool as the platform role = %+v, %v", created, err)
	}
	app, err := store.GetApplication(scope.WithPool(ctx, poolA), appA)
	if err != nil || app.PoolID != poolA {
		t.Fatalf("GetApplication of another pool = %+v, %v", app, err)
	}
	if _, err = store.GetPool(ctx, poolA); err != nil {
		t.Errorf("GetPool of another pool: %v", err)
	}

	// Move the application onto the new pool, and back out of it.
	if err = store.RepointApplication(ctx, appA, created.ID); err != nil {
		t.Fatalf("RepointApplication across pools: %v", err)
	}
	if app, err = store.GetApplication(scope.WithPool(ctx, created.ID), appA); err != nil ||
		app.PoolID != created.ID {
		t.Fatalf("the application was not moved: %+v, %v", app, err)
	}

	// The pool is in use until the application is gone.
	if err = store.DeletePool(ctx, created.ID, ""); !errors.Is(err, tenancy.ErrPoolInUse) {
		t.Errorf("DeletePool of a pool with an application = %v, want tenancy.ErrPoolInUse", err)
	}
	if err = store.DeleteApplication(scope.WithPool(ctx, created.ID), appA, ""); err != nil {
		t.Fatalf("DeleteApplication as the platform role: %v", err)
	}
	if err = store.DeletePool(ctx, created.ID, ""); err != nil {
		t.Errorf("DeletePool as the platform role: %v", err)
	}
}

// TestRowLevelSecurity_ApplicationPlatformLookupIsThePlatformRolesAlone: the lookup
// by id with no pool finds the row for the role that bypasses the policy, and
// answers "not found" to the application role unless the context carries the
// pool that owns the row.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_ApplicationPlatformLookupIsThePlatformRolesAlone(t *testing.T) {
	ctx := t.Context()
	platform := testhelper.PlatformPool(t, testPool)
	restricted := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
	appA := testhelper.NewApplication(t, testPool, poolA)

	got, err := NewStore(platform).GetApplicationPlatform(ctx, appA)
	if err != nil || got.PoolID != poolA {
		t.Fatalf("platform role: GetApplicationPlatform = %+v, %v; want the row of pool %s", got, err, poolA)
	}
	tenant := NewStore(restricted, WithRowLevelSecurity())
	for name, c := range map[string]context.Context{
		"no pool":    ctx,
		"other pool": scope.WithPool(ctx, poolB),
	} {
		if _, err = tenant.GetApplicationPlatform(c, appA); !errors.Is(err, tenancy.ErrApplicationNotFound) {
			t.Errorf("application role, %s: GetApplicationPlatform = %v, want ErrApplicationNotFound", name, err)
		}
	}
	if _, err = tenant.GetApplicationPlatform(scope.WithPool(ctx, poolA), appA); err != nil {
		t.Errorf("application role in the owning pool: %v, want its own row", err)
	}
}

// TestRowLevelSecurity_HostsResolveWithoutAPool: the edge resolves a host before it
// has a pool, so the application role reads the host row (host_lookup) and then the
// application inside the pool the row names; it still cannot write another pool's hosts.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_HostsResolveWithoutAPool(t *testing.T) {
	ctx := t.Context()
	restricted := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
	appA := testhelper.NewApplication(t, testPool, poolA)
	testhelper.NewApplication(t, testPool, poolB)
	host := "rls-" + appA + ".example.com"
	if _, err := testPool.Exec(ctx, `INSERT INTO application_hosts (host, app_id, pool_id)
	   VALUES ($1, $2::text::uuid, $3::text::uuid)`, host, appA, poolA); err != nil {
		t.Fatal(err)
	}

	svc := tenancy.NewService(NewStore(restricted, WithRowLevelSecurity(), WithRequiredPool()))
	app, err := svc.ResolveHost(ctx, host) // no pool on the context
	if err != nil || app.ID != appA || app.PoolID != poolA {
		t.Fatalf("ResolveHost with no pool = %+v, %v; want application %s in pool %s", app, err, appA, poolA)
	}
	other := scope.WithPool(ctx, poolB)
	if err = svc.RemoveHost(other, host); !errors.Is(err, tenancy.ErrHostNotFound) {
		t.Errorf("pool B removed pool A's host: %v, want ErrHostNotFound", err)
	}
	if _, err = svc.AddHost(
		other,
		appA,
		"stolen-"+appA+".example.com",
	); !errors.Is(
		err,
		tenancy.ErrApplicationNotFound,
	) {
		t.Errorf("pool B added a host to pool A's application: %v, want ErrApplicationNotFound", err)
	}
}

// TestRowLevelSecurity_OnlyThePlatformRoleChangesPlatformColumns: the suspension and the
// platform ceiling (allow_shared) belong to the platform role. The user_pools policy lets a
// role write its own pool's row, so a trigger refuses a change to those columns from a role
// that neither bypasses row-level security nor is a superuser, and still lets the application
// role rewrite the pool settings it owns with the ceiling unchanged.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_OnlyThePlatformRoleChangesPlatformColumns(t *testing.T) {
	ctx := t.Context()
	platform := testhelper.PlatformPool(t, testPool)
	restricted := testhelper.RestrictedPool(t, testPool)
	pool := testhelper.NewPool(t, testPool)
	inPool := scope.WithPool(ctx, pool)
	tenant := NewStore(restricted, WithRowLevelSecurity())
	platformStore := NewStore(platform)

	// The application role cannot suspend, resume or open sharing for its own pool.
	if err := tenant.SuspendPool(inPool, pool, "self"); !errors.Is(err, tenancy.ErrPlatformRoleRequired) {
		t.Errorf("application role SuspendPool = %v, want ErrPlatformRoleRequired", err)
	}
	if err := platformStore.SuspendPool(ctx, pool, "billing"); err != nil {
		t.Fatalf("platform role SuspendPool: %v", err)
	}
	if err := tenant.ResumePool(inPool, pool); !errors.Is(err, tenancy.ErrPlatformRoleRequired) {
		t.Errorf("application role ResumePool = %v, want ErrPlatformRoleRequired", err)
	}
	if got, _ := platformStore.GetPool(ctx, pool); !got.Suspended() {
		t.Error("the application role resumed its own suspended pool")
	}
	if err := platformStore.ResumePool(ctx, pool); err != nil {
		t.Fatalf("platform role ResumePool: %v", err)
	}

	settings := tenancy.PoolSettings{SessionScope: tenancy.ScopeApplication, PATScopeMax: tenancy.ScopeApplication}
	if err := tenant.UpdatePoolSettings(inPool, pool, settings); err != nil {
		t.Errorf("application role rewriting its settings with the ceiling unchanged = %v, want nil", err)
	}
	settings.AllowShared = true
	if err := tenant.UpdatePoolSettings(inPool, pool, settings); !errors.Is(err, tenancy.ErrPlatformRoleRequired) {
		t.Errorf("application role opening the ceiling = %v, want ErrPlatformRoleRequired", err)
	}
	if err := platformStore.UpdatePoolSettings(ctx, pool, settings); err != nil {
		t.Errorf("platform role opening the ceiling: %v", err)
	}
}

// TestRowLevelSecurity_OnlyThePlatformRoleRenamesOrDeletesAPool: the user_pools policy lets a role
// write its own pool's row, so the guard trigger also refuses a rename or a delete from a role
// that is neither a superuser nor BYPASSRLS.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_OnlyThePlatformRoleRenamesOrDeletesAPool(t *testing.T) {
	ctx := t.Context()
	platform := testhelper.PlatformPool(t, testPool)
	restricted := testhelper.RestrictedPool(t, testPool)
	pool := testhelper.NewPool(t, testPool)
	inPool := scope.WithPool(ctx, pool)
	tenant := NewStore(restricted, WithRowLevelSecurity())
	platformStore := NewStore(platform)

	if err := tenant.RenamePool(inPool, pool, "taken over"); !errors.Is(err, tenancy.ErrPlatformRoleRequired) {
		t.Errorf("application role RenamePool = %v, want ErrPlatformRoleRequired", err)
	}
	if got, _ := platformStore.GetPool(ctx, pool); got.Name == "taken over" {
		t.Error("the application role renamed its own pool")
	}
	if err := tenant.DeletePool(inPool, pool, ""); !errors.Is(err, tenancy.ErrPlatformRoleRequired) {
		t.Errorf("application role DeletePool = %v, want ErrPlatformRoleRequired", err)
	}
	if _, err := platformStore.GetPool(ctx, pool); err != nil {
		t.Errorf("the application role deleted its own pool: %v", err)
	}

	if err := platformStore.RenamePool(ctx, pool, "renamed"); err != nil {
		t.Errorf("platform role RenamePool: %v", err)
	}
	if err := platformStore.DeletePool(ctx, pool, ""); err != nil {
		t.Errorf("platform role DeletePool: %v", err)
	}
}
