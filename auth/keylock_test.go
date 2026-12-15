package auth

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// TestKeyLockSerializesOneKey confirms two callers of the same key do not
// overlap: the second waits until the first releases.
func TestKeyLockSerializesOneKey(t *testing.T) {
	t.Parallel()
	// synctest.Wait returns once every goroutine in the bubble is durably
	// blocked, so "the second caller is queued" is observed, not waited for.
	synctest.Test(t, func(t *testing.T) {
		var l keyLock
		ctx := t.Context()

		release, err := l.acquire(ctx, "k")
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}

		second := make(chan struct{})
		go func() {
			other, err := l.acquire(ctx, "k")
			if err != nil {
				t.Errorf("second acquire: %v", err)
				close(second)

				return
			}
			close(second)
			other()
		}()

		synctest.Wait()
		select {
		case <-second:
			t.Fatal("the second holder ran while the first held the key")
		default:
		}

		release()
		// A release that never wakes the waiter is a deadlock in the bubble.
		<-second
	})
}

// TestKeyLockDoesNotSerializeDifferentKeys keeps unrelated sign-ins parallel.
func TestKeyLockDoesNotSerializeDifferentKeys(t *testing.T) {
	t.Parallel()

	var l keyLock
	ctx := t.Context()

	first, err := l.acquire(ctx, "a")
	if err != nil {
		t.Fatalf("acquire a: %v", err)
	}
	defer first()

	acquired := make(chan struct{})
	go func() {
		release, err := l.acquire(ctx, "b")
		if err != nil {
			t.Errorf("acquire b: %v", err)
			close(acquired)

			return
		}
		close(acquired)
		release()
	}()

	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("a different key waited for the first")
	}
}

// TestKeyLockForgetsTheKey proves the map does not grow with the addresses
// someone tried: the entry goes when the last holder releases it.
func TestKeyLockForgetsTheKey(t *testing.T) {
	t.Parallel()

	var l keyLock

	for range 100 {
		release, err := l.acquire(t.Context(), "k")
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}
		release()
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.locks) != 0 {
		t.Fatalf("%d entries left behind, want none", len(l.locks))
	}
}

// TestKeyLockWaitsForTheContext keeps a queued sign-in from waiting past its
// deadline.
func TestKeyLockWaitsForTheContext(t *testing.T) {
	t.Parallel()

	var l keyLock
	release, err := l.acquire(t.Context(), "k")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	if _, err := l.acquire(ctx, "k"); err == nil {
		t.Fatal("a second holder acquired a held key instead of waiting for its context")
	}
}

// TestKeyLockConcurrentHoldersAllRun exercises the refcount under contention: a
// burst of the same key runs one at a time and none is dropped.
func TestKeyLockConcurrentHoldersAllRun(t *testing.T) {
	t.Parallel()

	var (
		l     keyLock
		wg    sync.WaitGroup
		mu    sync.Mutex
		order []int
	)

	for i := range 8 {
		wg.Go(func() {
			release, err := l.acquire(t.Context(), "k")
			if err != nil {
				t.Errorf("acquire: %v", err)

				return
			}
			defer release()
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
		})
	}
	wg.Wait()

	if len(order) != 8 {
		t.Fatalf("%d holders ran, want 8", len(order))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.locks) != 0 {
		t.Fatalf("%d entries left behind", len(l.locks))
	}
}
