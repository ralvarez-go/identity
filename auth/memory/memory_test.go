package memory

import (
	"context"
	"testing"
	"time"
)

func TestPreAuthExpiresAndIsConsumedByDelete(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewPreAuth()
	now := time.Now()
	store.tokens.now = func() time.Time { return now }

	if err := store.Set(ctx, "tok", "user-1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if id, ok, _ := store.Get(ctx, "tok"); !ok || id != "user-1" {
		t.Fatalf("get = %q, %v", id, ok)
	}

	now = now.Add(2 * time.Minute)
	if _, ok, _ := store.Get(ctx, "tok"); ok {
		t.Fatal("an expired token must miss")
	}

	now = now.Add(-2 * time.Minute)
	_ = store.Set(ctx, "tok2", "user-2", time.Minute)
	_ = store.Delete(ctx, "tok2")
	if _, ok, _ := store.Get(ctx, "tok2"); ok {
		t.Fatal("a deleted token must miss")
	}
}

func TestCeremonyCanBeTakenOnce(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewCeremonies()
	state := []byte("state")

	if err := store.SaveCeremony(ctx, "c1", "user-1", state, time.Minute); err != nil {
		t.Fatal(err)
	}
	state[0] = 'X' // the store keeps its own copy

	userID, got, ok, _ := store.TakeCeremony(ctx, "c1")
	if !ok || userID != "user-1" || string(got) != "state" {
		t.Fatalf("take = %q %q %v", userID, got, ok)
	}
	if _, _, ok, _ := store.TakeCeremony(ctx, "c1"); ok {
		t.Fatal("a ceremony must be consumable once")
	}
}

func TestPermCacheNeverStoresAStaleSetAfterAnInvalidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cache := NewPermCache()

	_, _, epoch, _ := cache.GetWithEpoch(ctx, "u")
	_ = cache.Invalidate(ctx, "u") // an invalidation races the database read

	stored, err := cache.SetIfEpoch(ctx, "u", []string{"a"}, time.Minute, epoch)
	if err != nil || stored {
		t.Fatalf("a set read before an invalidation must not be stored: %v, %v", stored, err)
	}

	_, _, epoch, _ = cache.GetWithEpoch(ctx, "u")
	if stored, _ := cache.SetIfEpoch(ctx, "u", []string{"a"}, time.Minute, epoch); !stored {
		t.Fatal("a set with the current epoch must be stored")
	}
	if got, ok, _ := cache.Get(ctx, "u"); !ok || len(got) != 1 {
		t.Fatalf("get = %v, %v", got, ok)
	}

	_ = cache.InvalidateAll(ctx)
	if _, ok, _ := cache.Get(ctx, "u"); ok {
		t.Fatal("invalidate-all must drop every set")
	}
}
