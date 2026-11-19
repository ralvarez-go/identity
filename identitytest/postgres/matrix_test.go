// Package postgres runs the multi-pool attack matrix over the Postgres
// adapters. It is a separate test package so the library's other tests need no
// database container.
package postgres_test

import (
	"flag"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/identity/v3/identitytest"
	"go.ralva.dev/identity/v3/internal/testhelper"
)

var testPool *pgxpool.Pool

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		// Container-backed package: the unit tier (-short) runs without Docker.
		fmt.Fprintln(os.Stderr, "skipping: container-backed tests need -short off")
		os.Exit(0)
	}
	pool, cleanup, err := testhelper.StartPostgres()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testPool = pool

	code := m.Run()
	cleanup()
	os.Exit(code)
}

// TestIntegrationAttackMatrixPostgres is the same phase-0 matrix over the Postgres
// adapters, with the stores' row-level-security setting off.
func TestIntegrationAttackMatrixPostgres(t *testing.T) {
	t.Parallel()
	identitytest.RunAttackMatrix(t, identitytest.NewMultiPoolPostgres(t, testPool, false))
}

// TestIntegrationAttackMatrixPostgresRLS is the matrix with the stores setting the pool
// parameter the policies read. The test database does not enable the policies,
// so this proves the Go-side filters hold without relying on them.
func TestIntegrationAttackMatrixPostgresRLS(t *testing.T) {
	t.Parallel()
	identitytest.RunAttackMatrix(t, identitytest.NewMultiPoolPostgres(t, testPool, true))
}

// TestIntegrationTenantMatrixRealPolicies runs the tenant rows with the application's stores on a
// role the policies apply to and the platform's work on a role that bypasses them. It is not
// parallel: it turns the policies on for the package's database.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestIntegrationTenantMatrixRealPolicies(t *testing.T) {
	appPool := testhelper.RestrictedPool(t, testPool)
	platformPool := testhelper.PlatformPool(t, testPool)
	identitytest.RunTenantMatrix(t, identitytest.NewMultiPoolPostgresPolicies(t, appPool, platformPool))
}
