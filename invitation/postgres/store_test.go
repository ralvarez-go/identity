package postgres

import (
	"context"
	"flag"
	"fmt"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/identity/v3/internal/testhelper"
	invdb "go.ralva.dev/identity/v3/invitation/postgres/db"
	"go.ralva.dev/identity/v3/invitation/storetest"
	"go.ralva.dev/identity/v3/scope"
)

var testPool *pgxpool.Pool

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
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

func TestStoreConformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) storetest.Fixture {
		t.Helper()
		tx := testhelper.BeginTx(t, testPool)
		userID := uuid.Must(uuid.NewV7()).String()
		if _, err := tx.Exec(context.Background(),
			`INSERT INTO users (id, email, name, password_hash, pool_id) VALUES ($1, $2, 'n', 'h', $3)`,
			userID, userID+"@example.com", scope.DefaultPoolID,
		); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		ctx := scope.WithPool(context.Background(), scope.DefaultPoolID)
		ctx = scope.WithApplication(ctx, scope.DefaultApplicationID, "default")
		return storetest.Fixture{
			Store:  &Store{q: invdb.New(tx)},
			Ctx:    ctx,
			UserID: userID,
			AppID:  scope.DefaultApplicationID,
			RoleID: uuid.Must(uuid.NewV7()).String(),
		}
	})
}
