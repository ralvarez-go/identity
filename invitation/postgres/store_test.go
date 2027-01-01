package postgres

import (
	"context"
	"flag"
	"fmt"
	"os"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

// savepointDB runs writes inside a savepoint so an expected unique-violation
// error does not abort the fixture's outer transaction.
type savepointDB struct{ tx pgx.Tx }

func (d savepointDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	sp, err := d.tx.Begin(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	tag, err := sp.Exec(ctx, sql, args...)
	if err != nil {
		_ = sp.Rollback(context.Background())
		return tag, err
	}
	if err := sp.Commit(ctx); err != nil {
		return tag, err
	}

	return tag, nil
}

func (d savepointDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return d.tx.Query(ctx, sql, args...)
}

type savepointRow struct {
	ctx  context.Context
	tx   pgx.Tx
	sql  string
	args []any
}

func (r savepointRow) Scan(dest ...any) error {
	sp, err := r.tx.Begin(r.ctx)
	if err != nil {
		return err
	}
	if err := sp.QueryRow(r.ctx, r.sql, r.args...).Scan(dest...); err != nil {
		_ = sp.Rollback(context.Background())

		return err
	}

	return sp.Commit(r.ctx)
}

func (d savepointDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return savepointRow{ctx: ctx, tx: d.tx, sql: sql, args: args}
}

func TestStoreConformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(t *testing.T) storetest.Fixture {
		t.Helper()
		tx := testhelper.BeginTx(t, testPool)
		userID := uuid.NewV7().String()
		if _, err := tx.Exec(context.Background(),
			`INSERT INTO users (id, email, name, password_hash, pool_id) VALUES ($1, $2, 'n', 'h', $3)`,
			userID, userID+"@example.com", scope.DefaultPoolID,
		); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		ctx := scope.WithPool(context.Background(), scope.DefaultPoolID)
		ctx = scope.WithApplication(ctx, scope.DefaultApplicationID, "default")
		return storetest.Fixture{
			Store:  &Store{q: invdb.New(savepointDB{tx: tx})},
			Ctx:    ctx,
			UserID: userID,
			AppID:  scope.DefaultApplicationID,
			RoleID: uuid.NewV7().String(),
		}
	})
}
