package cryptoops_test

import (
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/internal/cryptoops"
	"go.ralva.dev/identity/v3/internal/testhelper"
)

// A role the policies filter would report the rows it cannot see as gone.
//
//nolint:paralleltest // it starts a database
func TestStatus_refusesARoleThePoliciesApplyTo(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	require.NoError(t, err)
	defer cleanup()

	filtered := stdlib.OpenDBFromPool(testhelper.RestrictedPool(t, pool))
	defer func() { require.NoError(t, filtered.Close()) }()
	_, err = cryptoops.Status(t.Context(), filtered)
	require.ErrorIs(t, err, cryptoops.ErrRowsHidden)

	platform := stdlib.OpenDBFromPool(testhelper.PlatformPool(t, pool))
	defer func() { require.NoError(t, platform.Close()) }()
	counts, err := cryptoops.Status(t.Context(), platform)
	require.NoError(t, err)
	require.Empty(t, counts)
}
