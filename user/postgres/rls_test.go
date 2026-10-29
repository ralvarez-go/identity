package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/user"
)

//nolint:paralleltest // it commits the policies to the package's shared database
func TestRowLevelSecurity_StoreWorksAndTheDatabaseRefusesTheRest(t *testing.T) {
	ctx := t.Context()
	pool := testhelper.RestrictedPool(t, testPool)
	poolA, poolB := testhelper.NewPool(t, testPool), testhelper.NewPool(t, testPool)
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
