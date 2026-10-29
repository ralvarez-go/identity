// Package postgres runs the multi-pool attack matrix over the Postgres
// adapters. It is a separate test package so the library's other tests need no
// database container.
package postgres_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/v2/identitytest"
	"github.com/ralvarezdev/identity/v2/internal/testhelper"
)

var testPool *pgxpool.Pool

func TestMain(m *testing.M) {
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
