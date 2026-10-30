package identitytest_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

// EnsureRootAdmin is the shared bootstrap a deployment runs at start-up: it seeds the root tenant,
// then makes the first administrator in the root pool, so two runs leave one of each.
func TestEnsureRootAdmin_seedsTheRootAndTheFirstAdministratorInItsPool(t *testing.T) {
	t.Parallel()

	mp := identitytest.NewMultiPool(t)
	ctx := context.Background()

	root, err := mp.EnsureRootAdmin(ctx, mp.Org, "root@example.test", "a-long-password-1")
	require.NoError(t, err)
	require.Equal(t, org.RootTenantID, root.Tenant.ID)

	again, err := mp.EnsureRootAdmin(ctx, mp.Org, "root@example.test", "a-long-password-1")
	require.NoError(t, err)
	require.Equal(t, root.Pool.ID, again.Pool.ID)
	require.Equal(t, root.App.ID, again.App.ID)

	// The administrator lives in the root pool, not in the pools of the fixture.
	inRoot := scope.WithApplication(scope.WithPool(ctx, root.Pool.ID), root.App.ID, root.App.Code)
	_, err = mp.Service.Login(inRoot, "root@example.test", "a-long-password-1", auth.DeviceInfo{})
	require.NoError(t, err)
}

func TestEnsureRootAdmin_stopsWhenTheRootCannotBeSeeded(t *testing.T) {
	t.Parallel()

	mp := identitytest.NewMultiPool(t)
	ctx := scope.WithTenant(context.Background(), org.DefaultTenantID)

	_, err := mp.EnsureRootAdmin(ctx, mp.Org, "root@example.test", "a-long-password-1")
	require.ErrorIs(t, err, org.ErrPlatformOnly)
}
