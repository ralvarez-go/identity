package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/migrations/rls"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/user"
)

// rlsPool enables the policies in the shared test database and returns a pool
// whose connections run as a role they apply to. Superusers skip row-level
// security, so the other tests of the package, which run as one, are unaffected.
func rlsPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	for _, stmt := range []string{
		rls.Enable(),
		`CREATE ROLE rls_app NOLOGIN`,
		`GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_app`,
	} {
		if _, err := testPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%.40q: %v", stmt, err)
		}
	}
	cfg := testPool.Config().Copy()
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, `SET ROLE rls_app`)

		return err //nolint:wrapcheck // test setup
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	return pool
}

//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_StoreWorksAndTheDatabaseRefusesTheRest(t *testing.T) {
	ctx := t.Context()
	pool := rlsPool(t)
	poolA, poolB := uuid.New().String(), uuid.New().String()
	for _, p := range []string{poolA, poolB} {
		if _, err := testPool.Exec(
			ctx,
			`INSERT INTO user_pools (id, code, name) VALUES ($1::text::uuid, $1::text, $1::text)`,
			p,
		); err != nil {
			t.Fatalf("seed pool: %v", err)
		}
	}
	a, b := scope.WithPool(ctx, poolA), scope.WithPool(ctx, poolB)
	store := NewStore(pool, WithRowLevelSecurity())
	u := newUser(t, time.Now().UTC().Truncate(time.Microsecond))

	if err := store.Save(a, u); err != nil {
		t.Fatalf("Save in the owning pool under row-level security: %v", err)
	}
	if _, err := store.FindByID(a, u.ID); err != nil {
		t.Errorf("FindByID in the owning pool: %v", err)
	}
	if _, err := store.FindByID(b, u.ID); !errors.Is(err, user.ErrNotFound) {
		t.Errorf("FindByID from another pool = %v, want user.ErrNotFound", err)
	}

	// The database refuses even a query that forgot the pool filter.
	db := pgkit.NewContextDB(pool, scope.PoolSetting)
	var n int
	if err := db.QueryRow(b, `SELECT count(*) FROM users WHERE id = $1`, u.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("a raw query from pool B sees %d of pool A's users (%v), want 0", n, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil || n != 0 {
		t.Errorf("a query with no pool setting sees %d users (%v), want 0", n, err)
	}

	// A store built without the option sets nothing, so the policy refuses its write.
	bare := NewStore(pool)
	if err := bare.Save(a, newUser(t, time.Now().UTC())); err == nil {
		t.Error("a store that sets no pool saved a user under row-level security, want the policy to refuse it")
	}
}
