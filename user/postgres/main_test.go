package postgres

import (
	"flag"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/identity/v3/internal/testhelper"
)

// testPool is shared by every test in this package: TestMain starts one
// Postgres container for the whole run, and each test isolates itself via
// testhelper.BeginTx instead of paying for its own container.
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
