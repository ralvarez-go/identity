package memory_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

func TestEnsureRoot_seedsThePoolAndTheApplicationOfTheRootTenant(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	root, err := svc.EnsureRoot(context.Background())
	require.NoError(t, err)

	require.Equal(t, org.RootTenantID, root.Tenant.ID)
	require.Equal(t, root.Pool.ID, root.Tenant.AdminPoolID)
	require.Equal(
		t,
		root.Pool.ID,
		root.Tenant.DefaultPoolID,
		"the root tenant has no end users, so one pool serves both",
	)
	require.Equal(t, org.RootTenantID, root.Pool.TenantID)
	require.Equal(t, org.TenantAdminPoolCode(org.RootCode), root.Pool.Code)
	require.True(t, root.App.IsRoot)
	require.Equal(t, root.Pool.ID, root.App.PoolID)
	require.Equal(t, org.TenantConsoleCode(org.RootCode), root.App.Code)

	stored, err := svc.GetTenant(context.Background(), org.RootTenantID)
	require.NoError(t, err)
	require.Equal(t, root.Pool.ID, stored.AdminPoolID)
}

func TestEnsureRoot_isIdempotent(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	first, err := svc.EnsureRoot(context.Background())
	require.NoError(t, err)
	second, err := svc.EnsureRoot(context.Background())
	require.NoError(t, err)

	require.Equal(t, first.Pool.ID, second.Pool.ID)
	require.Equal(t, first.App.ID, second.App.ID)
}

func TestEnsureRoot_adoptsWhatTheRootTenantAlreadyHolds(t *testing.T) {
	t.Parallel()

	// A deployment migrated from identity-service's EnsureSystem: its own pool and root application
	// already belong to the root tenant (migration 048 named the pool on the tenant).
	svc, store := newTenantService()
	ctx := context.Background()
	pool, err := store.CreatePool(
		ctx,
		org.Pool{
			ID:       "00000000-0000-7000-8000-0000000000a1",
			Code:     "operators",
			Name:     "Operators",
			TenantID: org.RootTenantID,
		},
	)
	require.NoError(t, err)
	app, err := store.CreateApplication(scope.WithPool(ctx, pool.ID), org.Application{
		ID: "00000000-0000-7000-8000-0000000000b1", Code: "console", Name: "Console", PoolID: pool.ID, IsRoot: true,
	})
	require.NoError(t, err)
	require.NoError(t, store.NameTenantPools(ctx, org.RootTenantID, pool.ID, pool.ID))

	root, err := svc.EnsureRoot(ctx)
	require.NoError(t, err)
	require.Equal(t, pool.ID, root.Pool.ID)
	require.Equal(t, app.ID, root.App.ID)

	pools, err := store.ListPoolsByTenant(ctx, org.RootTenantID, org.Page{Limit: 10})
	require.NoError(t, err)
	require.Len(t, pools, 1, "nothing new was created")
}

func TestEnsureRoot_refusesARootCodeHeldByAnotherTenant(t *testing.T) {
	t.Parallel()

	svc, store := newTenantService()
	_, err := store.CreatePool(context.Background(), org.Pool{
		ID: "00000000-0000-7000-8000-0000000000c1", Code: org.TenantAdminPoolCode(org.RootCode), Name: "Squatter",
		TenantID: org.DefaultTenantID,
	})
	require.NoError(t, err)

	_, err = svc.EnsureRoot(context.Background())
	require.ErrorIs(t, err, org.ErrRootCodeConflict)
}

func TestEnsureRoot_isPlatformWork(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	_, err := svc.EnsureRoot(scope.WithTenant(context.Background(), org.DefaultTenantID))
	require.ErrorIs(t, err, org.ErrPlatformOnly)
}

func TestEnsureRoot_concurrentCallersAdoptTheWinnersRows(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	const callers = 8
	roots := make([]org.Root, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			roots[i], errs[i] = svc.EnsureRoot(context.Background())
		})
	}
	wg.Wait()

	for i := range callers {
		require.NoError(t, errs[i])
		require.Equal(t, roots[0].Pool.ID, roots[i].Pool.ID)
		require.Equal(t, roots[0].App.ID, roots[i].App.ID)
	}
}
