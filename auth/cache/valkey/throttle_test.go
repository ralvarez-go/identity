package valkey

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ralvarezdev/identity/auth"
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

	time.Sleep(1500 * time.Millisecond)

	if err := throttle.Check(ctx, key); err != nil {
		t.Fatalf("expected no error after window expiry, got: %v", err)
	}
}
