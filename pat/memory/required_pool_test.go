package memory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/pat/memory"
	"github.com/ralvarezdev/identity/v2/scope"
)

func TestStore_RequiresThePoolWhenAsked(t *testing.T) {
	t.Parallel()

	store := memory.NewStore(memory.WithRequiredPool())
	if _, err := store.GetByHash(context.Background(), "any"); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("GetByHash without a pool = %v, want scope.ErrNoPool", err)
	}
}
