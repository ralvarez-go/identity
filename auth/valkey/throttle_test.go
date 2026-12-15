package valkey

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/auth"
)

func TestThrottle_CheckWithinLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	throttle := NewThrottle(testClient, 3, time.Minute)
	key := uuid.New().String()

	if err := throttle.RecordFailure(ctx, key); err != nil {
		t.Fatalf("failed to record failure: %v", err)
	}

	if err := throttle.Check(ctx, key); err != nil {
		t.Fatalf("expected no error within limit, got: %v", err)
	}
}

func TestThrottle_LockoutAtMax(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	throttle := NewThrottle(testClient, 3, time.Minute)
	key := uuid.New().String()

	for range 3 {
		if err := throttle.RecordFailure(ctx, key); err != nil {
			t.Fatalf("failed to record failure: %v", err)
		}
	}

	err := throttle.Check(ctx, key)
	if !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("expected ErrLockedOut, got: %v", err)
	}
}

func TestThrottle_CheckNoCounter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	throttle := NewThrottle(testClient, 3, time.Minute)

	if err := throttle.Check(ctx, uuid.New().String()); err != nil {
		t.Fatalf("expected no error with no counter, got: %v", err)
	}
}

func TestThrottle_Reset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	throttle := NewThrottle(testClient, 3, time.Minute)
	key := uuid.New().String()

	for range 3 {
		if err := throttle.RecordFailure(ctx, key); err != nil {
			t.Fatalf("failed to record failure: %v", err)
		}
	}

	if err := throttle.Reset(ctx, key); err != nil {
		t.Fatalf("failed to reset throttle: %v", err)
	}

	if err := throttle.Check(ctx, key); err != nil {
		t.Fatalf("expected no error after reset, got: %v", err)
	}
}

func TestThrottle_WindowExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	throttle := NewThrottle(testClient, 2, 1*time.Second)
	key := uuid.New().String()

	for range 2 {
		if err := throttle.RecordFailure(ctx, key); err != nil {
			t.Fatalf("failed to record failure: %v", err)
		}
	}

	if err := throttle.Check(ctx, key); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("expected ErrLockedOut before window expiry, got: %v", err)
	}

	awaitGone(t, "throttle window still locked after its ttl", func() bool {
		return throttle.Check(ctx, key) == nil
	})

	if err := throttle.Check(ctx, key); err != nil {
		t.Fatalf("expected no error after window expiry, got: %v", err)
	}
}

func TestThrottle_IncrementAttempts_IsAtomicAndReturnsNewCount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := NewThrottle(testClient, 100, time.Minute)
	var _ auth.AttemptIncrementer = th
	key := uuid.New().String()

	const workers = 50
	seen := make(chan int, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			n, err := th.IncrementAttempts(ctx, key)
			if err != nil {
				t.Errorf("IncrementAttempts: %v", err)
			}
			seen <- n
		})
	}
	wg.Wait()
	close(seen)
	got := map[int]bool{}
	for n := range seen {
		got[n] = true
	}
	if len(got) != workers {
		t.Errorf("got %d distinct counts, want %d (every increment must see a unique value)", len(got), workers)
	}
	if n, _ := th.Attempts(ctx, key); n != workers {
		t.Errorf("Attempts = %d, want %d", n, workers)
	}
}

func TestThrottle_BeginAttemptAllowsExactlyTheLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	throttle := NewThrottle(testClient, 3, time.Minute)
	key := uuid.New().String()

	for i := range 3 {
		if err := throttle.BeginAttempt(ctx, key); err != nil {
			t.Fatalf("attempt %d refused, want it within the limit: %v", i+1, err)
		}
	}
	if err := throttle.BeginAttempt(ctx, key); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("attempt 4 = %v, want ErrLockedOut", err)
	}
	if err := throttle.Reset(ctx, key); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := throttle.BeginAttempt(ctx, key); err != nil {
		t.Errorf("attempt after a reset refused: %v", err)
	}
}

// TestThrottle_RetryAfterIsTheTTL is the Valkey half of the hint a transport
// turns into Retry-After.
func TestThrottle_RetryAfterIsTheTTL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := NewThrottle(testClient, 3, time.Hour)

	if wait, err := th.RetryAfter(ctx, "never@example.com"); err != nil || wait != 0 {
		t.Fatalf("RetryAfter with no window = %v, %v; want 0, nil", wait, err)
	}
	if err := th.RecordFailure(ctx, "r@example.com"); err != nil {
		t.Fatalf("RecordFailure: %v", err)
	}
	wait, err := th.RetryAfter(ctx, "r@example.com")
	if err != nil {
		t.Fatalf("RetryAfter: %v", err)
	}
	if wait <= 0 || wait > time.Hour {
		t.Fatalf("RetryAfter = %v, want a positive value within the hour", wait)
	}
}
