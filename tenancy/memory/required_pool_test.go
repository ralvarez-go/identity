package memory_test

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/tenancy/memory"
)

// TestStore_RequiresThePoolWhenAsked proves the option guards the tenant-scoped
// calls only: the pool administration still works without a pool on the context.
func TestStore_RequiresThePoolWhenAsked(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := memory.NewStore(memory.WithRequiredPool())

	if _, err := store.GetApplication(ctx, uuid.New().String()); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("GetApplication without a pool = %v, want scope.ErrNoPool", err)
	}
	if _, err := store.ListApplications(ctx, tenancy.Page{Limit: 1}); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("ListApplications without a pool = %v, want scope.ErrNoPool", err)
	}

	if _, err := store.CreatePool(ctx, tenancy.Pool{
		ID: uuid.New().String(), Code: "req-" + uuid.New().String()[:8], Name: "P",
	}); err != nil {
		t.Errorf("CreatePool is platform work and needs no pool: %v", err)
	}
	if _, err := store.ListPools(ctx, tenancy.Page{Limit: 1}); err != nil {
		t.Errorf("ListPools is platform work and needs no pool: %v", err)
	}
}
