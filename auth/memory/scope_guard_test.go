package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	authmemory "github.com/ralvarezdev/identity/v2/auth/memory"
	"github.com/ralvarezdev/identity/v2/scope"
)

// TestRequiredPoolFailsClosed proves the Go-side half of the isolation on the
// memory adapter: with WithRequiredPool a call whose context carries no pool is
// refused with scope.ErrNoPool instead of acting in the default pool.
func TestRequiredPoolFailsClosed(t *testing.T) {
	t.Parallel()

	store := authmemory.NewStore(authmemory.WithRequiredPool())
	bare := context.Background()
	if !store.RequiresPool() {
		t.Fatal("RequiresPool = false after WithRequiredPool")
	}

	token := auth.AccessToken{
		ID: "00000000-0000-7000-8000-000000000001", UserID: "u1",
		Hash: "h1", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := store.SaveAccessToken(bare, token); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("SaveAccessToken without a pool = %v, want scope.ErrNoPool", err)
	}
	if _, err := store.IsAccessTokenActive(bare, token.ID); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("IsAccessTokenActive without a pool = %v, want scope.ErrNoPool", err)
	}
	if _, err := store.FindRefreshTokenByHash(bare, "h"); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("FindRefreshTokenByHash without a pool = %v, want scope.ErrNoPool", err)
	}
	if _, err := store.CreateRole(bare, auth.Role{ID: "r1", Code: "admin", Name: "Admin"}); !errors.Is(
		err, scope.ErrNoPool,
	) {
		t.Errorf("CreateRole without a pool = %v, want scope.ErrNoPool", err)
	}

	ctx := scope.WithPool(bare, "p1")
	if err := store.SaveAccessToken(ctx, token); err != nil {
		t.Fatalf("SaveAccessToken with a pool: %v", err)
	}
	if active, err := store.IsAccessTokenActive(ctx, token.ID); err != nil || !active {
		t.Errorf("IsAccessTokenActive with a pool = %v, %v", active, err)
	}
}

// TestWithoutRequiredPoolKeepsTheDefault proves the option is opt-in: a store
// built without it keeps the single-pool behavior.
func TestWithoutRequiredPoolKeepsTheDefault(t *testing.T) {
	t.Parallel()

	store := authmemory.NewStore()
	if store.RequiresPool() {
		t.Fatal("RequiresPool = true on a default memory store")
	}
	token := auth.AccessToken{
		ID: "00000000-0000-7000-8000-000000000002", UserID: "u1",
		Hash: "h2", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := store.SaveAccessToken(context.Background(), token); err != nil {
		t.Fatalf("SaveAccessToken without WithRequiredPool: %v", err)
	}
}
