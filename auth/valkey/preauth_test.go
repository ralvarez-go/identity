package valkey

import (
	"context"
	"testing"
	"time"
	"uuid"
)

func TestPreAuth_SetGet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewPreAuth(testClient)
	token := uuid.New().String()
	userID := uuid.New().String()

	if err := store.Set(ctx, token, userID, time.Minute); err != nil {
		t.Fatalf("failed to set pre-auth token: %v", err)
	}

	got, ok, err := store.Get(ctx, token)
	if err != nil {
		t.Fatalf("failed to get pre-auth token: %v", err)
	}
	if !ok {
		t.Fatal("expected token hit, got miss")
	}
	if got != userID {
		t.Errorf("expected userID %q, got %q", userID, got)
	}
}

func TestPreAuth_GetMiss(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewPreAuth(testClient)

	_, ok, err := store.Get(ctx, uuid.New().String())
	if err != nil {
		t.Fatalf("expected no error on miss, got: %v", err)
	}
	if ok {
		t.Fatal("expected miss, got hit")
	}
}

func TestPreAuth_Delete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewPreAuth(testClient)
	token := uuid.New().String()
	userID := uuid.New().String()

	if err := store.Set(ctx, token, userID, time.Minute); err != nil {
		t.Fatalf("failed to set pre-auth token: %v", err)
	}
	if err := store.Delete(ctx, token); err != nil {
		t.Fatalf("failed to delete pre-auth token: %v", err)
	}

	_, ok, err := store.Get(ctx, token)
	if err != nil {
		t.Fatalf("failed to get pre-auth token after delete: %v", err)
	}
	if ok {
		t.Fatal("expected miss after delete (replay prevention), got hit")
	}
}

func TestPreAuth_Expiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewPreAuth(testClient)
	token := uuid.New().String()
	userID := uuid.New().String()

	if err := store.Set(ctx, token, userID, 1*time.Second); err != nil {
		t.Fatalf("failed to set pre-auth token: %v", err)
	}

	awaitGone(t, "pre-auth token still present after its ttl", func() bool {
		_, ok, err := store.Get(ctx, token)
		return err == nil && !ok
	})

	_, ok, err := store.Get(ctx, token)
	if err != nil {
		t.Fatalf("failed to get pre-auth token after ttl: %v", err)
	}
	if ok {
		t.Fatal("expected miss after ttl expiry, got hit")
	}
}
