package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/user"
	"github.com/ralvarezdev/identity/v2/user/memory"
)

func TestStore_RequiredPoolRefusesAnUnscopedCall(t *testing.T) {
	t.Parallel()
	store := memory.NewStore(memory.WithRequiredPool())
	email, err := user.NewEmail(uuid.New().String() + "@example.com")
	if err != nil {
		t.Fatalf("email: %v", err)
	}
	now := time.Now().UTC()
	u := user.User{ID: uuid.New().String(), Email: email, Status: user.StatusActive, CreatedAt: now, UpdatedAt: now}

	if err := store.Save(context.Background(), u); !errors.Is(err, scope.ErrNoPool) {
		t.Fatalf("Save without a pool = %v, want scope.ErrNoPool", err)
	}
	if _, err := store.CountUsers(context.Background()); !errors.Is(err, scope.ErrNoPool) {
		t.Errorf("CountUsers without a pool = %v, want scope.ErrNoPool", err)
	}
	scoped := scope.WithPool(context.Background(), scope.DefaultPoolID)
	if err := store.Save(scoped, u); err != nil {
		t.Fatalf("Save with a pool: %v", err)
	}
	if _, err := store.FindByID(scoped, u.ID); err != nil {
		t.Errorf("FindByID with a pool: %v", err)
	}
}
