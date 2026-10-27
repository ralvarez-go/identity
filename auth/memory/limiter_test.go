package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

const limiterMax = 3

func TestAttemptLimiter_LocksOutAtTheThresholdAndResets(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	l := NewAttemptLimiter(limiterMax, time.Minute)

	if err := l.Check(ctx, "user@example.com"); err != nil {
		t.Fatalf("Check before any failure = %v, want nil", err)
	}
	for i := range limiterMax {
		if err := l.RecordFailure(ctx, "user@example.com"); err != nil {
			t.Fatalf("RecordFailure %d = %v", i, err)
		}
	}
	if err := l.Check(ctx, "user@example.com"); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("Check at the threshold = %v, want auth.ErrLockedOut", err)
	}
	if n, _ := l.Attempts(ctx, "user@example.com"); n != limiterMax {
		t.Fatalf("Attempts = %d, want %d", n, limiterMax)
	}

	// Another key has its own window.
	if err := l.Check(ctx, "other@example.com"); err != nil {
		t.Errorf("another key is locked out: %v", err)
	}

	if err := l.Reset(ctx, "user@example.com"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if n, _ := l.Attempts(ctx, "user@example.com"); n != 0 {
		t.Errorf("Attempts after Reset = %d, want 0", n)
	}
}

func TestAttemptLimiter_WindowIsFixedFromTheFirstFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	l := NewAttemptLimiter(limiterMax, time.Minute)
	start := time.Now()
	l.now = func() time.Time { return start }

	_ = l.RecordFailure(ctx, "k")
	l.now = func() time.Time { return start.Add(30 * time.Second) }
	_ = l.RecordFailure(ctx, "k") // must not move the window out
	if n, _ := l.Attempts(ctx, "k"); n != 2 {
		t.Fatalf("Attempts = %d, want 2", n)
	}

	l.now = func() time.Time { return start.Add(time.Minute + time.Second) }
	if n, _ := l.Attempts(ctx, "k"); n != 0 {
		t.Errorf("Attempts after the window = %d, want 0", n)
	}
	if err := l.Check(ctx, "k"); err != nil {
		t.Errorf("Check after the window = %v, want nil", err)
	}
}

func TestAttemptLimiter_BeginAttemptAllowsExactlyTheMaximum(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	l := NewAttemptLimiter(limiterMax, time.Minute)

	for i := range limiterMax {
		if err := l.BeginAttempt(ctx, "k"); err != nil {
			t.Fatalf("BeginAttempt %d = %v, want nil", i+1, err)
		}
	}
	if err := l.BeginAttempt(ctx, "k"); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("BeginAttempt above the maximum = %v, want auth.ErrLockedOut", err)
	}
}
