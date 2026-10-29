package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/user"
)

// newPool inserts a pool and returns its id.
func newPool(t *testing.T, tx pgx.Tx, code string) string {
	t.Helper()

	id := uuid.New().String()
	if _, err := tx.Exec(context.Background(),
		`INSERT INTO user_pools (id, code, name) VALUES ($1, $2, $2)`, id, code); err != nil {
		t.Fatalf("seed pool: %v", err)
	}

	return id
}

func userWithEmail(t *testing.T, email string) user.User {
	t.Helper()

	e, err := user.NewEmail(email)
	if err != nil {
		t.Fatalf("email: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)

	return user.User{
		ID: uuid.New().String(), Email: e, Name: "T", PasswordHash: "x",
		Status: user.StatusActive, CreatedAt: now, UpdatedAt: now,
	}
}

func TestStore_ScopedPoolsAreSeparateEmailNamespaces(t *testing.T) {
	t.Parallel()
	store, tx := newTestStore(t)
	poolA := newPool(t, tx, "scope-a-"+uuid.New().String()[:8])
	poolB := newPool(t, tx, "scope-b-"+uuid.New().String()[:8])
	ctxA := scope.WithPool(context.Background(), poolA)
	ctxB := scope.WithPool(context.Background(), poolB)

	a := userWithEmail(t, "same@example.com")
	b := userWithEmail(t, "same@example.com")
	if err := store.Save(ctxA, a); err != nil {
		t.Fatalf("save in pool a: %v", err)
	}
	if err := store.Save(ctxB, b); err != nil {
		t.Fatalf("the same email in another pool must be allowed: %v", err)
	}

	gotA, err := store.FindByEmail(ctxA, "same@example.com")
	if err != nil || gotA.ID != a.ID || gotA.PoolID != poolA {
		t.Fatalf("pool a lookup: %+v, %v", gotA, err)
	}
	gotB, err := store.FindByEmail(ctxB, "same@example.com")
	if err != nil || gotB.ID != b.ID || gotB.PoolID != poolB {
		t.Fatalf("pool b lookup: %+v, %v", gotB, err)
	}

	// The default pool does not see either.
	if _, err := store.FindByEmail(context.Background(), "same@example.com"); !errors.Is(err, user.ErrNotFound) {
		t.Fatalf("default pool: want ErrNotFound, got %v", err)
	}
}

func TestStore_ScopedListCountAndSearchStayInThePool(t *testing.T) {
	t.Parallel()
	store, tx := newTestStore(t)
	poolA := newPool(t, tx, "scope-la-"+uuid.New().String()[:8])
	poolB := newPool(t, tx, "scope-lb-"+uuid.New().String()[:8])
	ctxA := scope.WithPool(context.Background(), poolA)
	ctxB := scope.WithPool(context.Background(), poolB)

	for _, e := range []string{"one@example.com", "two@example.com"} {
		if err := store.Save(ctxA, userWithEmail(t, e)); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	if err := store.Save(ctxB, userWithEmail(t, "three@example.com")); err != nil {
		t.Fatalf("save: %v", err)
	}

	if n, err := store.CountUsers(ctxA); err != nil || n != 2 {
		t.Fatalf("pool a count = %d, %v; want 2", n, err)
	}
	if n, err := store.CountUsers(ctxB); err != nil || n != 1 {
		t.Fatalf("pool b count = %d, %v; want 1", n, err)
	}

	listed, err := store.ListUsers(ctxA, 10, user.Cursor{})
	if err != nil || len(listed) != 2 {
		t.Fatalf("pool a list = %d, %v; want 2", len(listed), err)
	}

	found, err := store.SearchByEmail(ctxB, "t", 10)
	if err != nil || len(found) != 1 || found[0].Email.String() != "three@example.com" {
		t.Fatalf("pool b search = %+v, %v", found, err)
	}
}

func TestStore_RequiredPoolRefusesAnUnscopedCall(t *testing.T) {
	t.Parallel()
	store, _ := newTestStore(t)
	store.required = true
	u := newUser(t, time.Now().UTC().Truncate(time.Microsecond))

	if err := store.Save(context.Background(), u); !errors.Is(err, scope.ErrNoPool) {
		t.Fatalf("Save without a pool = %v, want scope.ErrNoPool", err)
	}
	if _, err := store.FindByID(context.Background(), u.ID); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("FindByID without a pool = %v, want scope.ErrNoPool", err)
	}
	scoped := scope.WithPool(context.Background(), scope.DefaultPoolID)
	if err := store.Save(scoped, u); err != nil {
		t.Fatalf("Save with a pool: %v", err)
	}
	if _, err := store.FindByID(scoped, u.ID); err != nil {
		t.Errorf("FindByID with a pool: %v", err)
	}
}
