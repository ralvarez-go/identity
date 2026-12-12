package valkey

import (
	"context"
	"testing"
	"time"
	"uuid"
)

func TestPermCache_SetGet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cache := NewPermCache(testClient)
	userID := uuid.New().String()
	perms := []string{"user:read", "user:write"}

	if err := cache.Set(ctx, userID, perms, time.Minute); err != nil {
		t.Fatalf("failed to set perms: %v", err)
	}

	got, ok, err := cache.Get(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get perms: %v", err)
	}
	if !ok {
		t.Fatal("expected cache hit, got miss")
	}
	if len(got) != len(perms) || got[0] != perms[0] || got[1] != perms[1] {
		t.Errorf("expected %v, got %v", perms, got)
	}
}

func TestPermCache_GetMiss(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cache := NewPermCache(testClient)

	got, ok, err := cache.Get(ctx, uuid.New().String())
	if err != nil {
		t.Fatalf("expected no error on miss, got: %v", err)
	}
	if ok {
		t.Fatal("expected cache miss, got hit")
	}
	if got != nil {
		t.Errorf("expected nil perms on miss, got %v", got)
	}
}

func TestPermCache_Invalidate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cache := NewPermCache(testClient)
	userID := uuid.New().String()

	if err := cache.Set(ctx, userID, []string{"user:read"}, time.Minute); err != nil {
		t.Fatalf("failed to set perms: %v", err)
	}

	if err := cache.Invalidate(ctx, userID); err != nil {
		t.Fatalf("failed to invalidate perms: %v", err)
	}

	_, ok, err := cache.Get(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get perms after invalidate: %v", err)
	}
	if ok {
		t.Fatal("expected cache miss after invalidate, got hit")
	}
}

func TestPermCache_Expiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cache := NewPermCache(testClient)
	userID := uuid.New().String()

	if err := cache.Set(ctx, userID, []string{"user:read"}, 1*time.Second); err != nil {
		t.Fatalf("failed to set perms: %v", err)
	}

	awaitGone(t, "perms still cached after their ttl", func() bool {
		_, ok, err := cache.Get(ctx, userID)
		return err == nil && !ok
	})

	_, ok, err := cache.Get(ctx, userID)
	if err != nil {
		t.Fatalf("failed to get perms after ttl: %v", err)
	}
	if ok {
		t.Fatal("expected cache miss after ttl expiry, got hit")
	}
}
