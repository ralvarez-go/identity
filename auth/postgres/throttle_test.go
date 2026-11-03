package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.ralvarez.dev/identity/v3/auth"
	"go.ralvarez.dev/identity/v3/internal/testhelper"
)

func TestThrottle_LocksOutAtTheThresholdAndResets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := newThrottle(testhelper.BeginTx(t, testPool), 3, time.Hour)

	for i := range 2 {
		if err := th.RecordFailure(ctx, "a@example.com"); err != nil {
			t.Fatalf("failure %d: %v", i, err)
		}
		if err := th.Check(ctx, "a@example.com"); err != nil {
			t.Fatalf("locked after %d failures, want within the limit: %v", i+1, err)
		}
	}
	if err := th.RecordFailure(ctx, "a@example.com"); err != nil {
		t.Fatalf("third failure: %v", err)
	}
	if err := th.Check(ctx, "a@example.com"); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("Check after 3 failures = %v, want ErrLockedOut", err)
	}

	// Another key is unaffected.
	if err := th.Check(ctx, "b@example.com"); err != nil {
		t.Errorf("an unrelated key is locked: %v", err)
	}

	if err := th.Reset(ctx, "a@example.com"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := th.Check(ctx, "a@example.com"); err != nil {
		t.Errorf("still locked after a reset: %v", err)
	}
}

func TestThrottle_CountsAndIncrements(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := newThrottle(testhelper.BeginTx(t, testPool), 5, time.Hour)

	if n, err := th.Attempts(ctx, "k"); err != nil || n != 0 {
		t.Fatalf("Attempts on a new key = %d, %v; want 0", n, err)
	}
	for want := 1; want <= 3; want++ {
		n, err := th.IncrementAttempts(ctx, "k")
		if err != nil || n != want {
			t.Fatalf("IncrementAttempts = %d, %v; want %d", n, err, want)
		}
	}
	if n, err := th.Attempts(ctx, "k"); err != nil || n != 3 {
		t.Errorf("Attempts = %d, %v; want 3", n, err)
	}
}

func TestThrottle_AnExpiredWindowStartsOver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tx := testhelper.BeginTx(t, testPool)
	th := newThrottle(tx, 2, time.Hour)

	for range 2 {
		if err := th.RecordFailure(ctx, "k"); err != nil {
			t.Fatal(err)
		}
	}
	if err := th.Check(ctx, "k"); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("Check = %v, want locked", err)
	}

	// Age the window past its length: the lockout is over, and the next failure
	// is the first of a new window.
	if _, err := tx.Exec(ctx, `UPDATE auth_attempts SET window_start = window_start - interval '2 hours'`); err != nil {
		t.Fatalf("age the window: %v", err)
	}
	if err := th.Check(ctx, "k"); err != nil {
		t.Errorf("still locked after the window ran out: %v", err)
	}
	if n, err := th.IncrementAttempts(ctx, "k"); err != nil || n != 1 {
		t.Errorf("first failure of a new window = %d, %v; want 1", n, err)
	}
}

func TestThrottle_FailuresDoNotExtendTheWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tx := testhelper.BeginTx(t, testPool)
	th := newThrottle(tx, 100, time.Hour)

	if err := th.RecordFailure(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE auth_attempts SET window_start = window_start - interval '30 minutes'`,
	); err != nil {
		t.Fatal(err)
	}
	var before time.Time
	if err := tx.QueryRow(ctx, `SELECT window_start FROM auth_attempts`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := th.RecordFailure(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	var after time.Time
	if err := tx.QueryRow(ctx, `SELECT window_start FROM auth_attempts`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(before) {
		t.Errorf("window_start moved from %v to %v; a failure must not extend the window", before, after)
	}
}

func TestThrottle_StoresOnlyAHashOfTheKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tx := testhelper.BeginTx(t, testPool)
	th := newThrottle(tx, 3, time.Hour)

	if err := th.RecordFailure(ctx, "someone@example.com"); err != nil {
		t.Fatal(err)
	}
	var found bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM auth_attempts WHERE convert_from(key_hash, 'LATIN1') LIKE '%example.com%')`,
	).Scan(&found); err != nil {
		t.Fatal(err)
	}
	if found {
		t.Error("the key is stored in the clear")
	}
}

func TestThrottle_PruneDropsOnlyExpiredWindows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tx := testhelper.BeginTx(t, testPool)
	th := newThrottle(tx, 3, time.Hour)

	for _, k := range []string{"old", "fresh"} {
		if err := th.RecordFailure(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx,
		`UPDATE auth_attempts SET window_start = window_start - interval '2 hours' WHERE key_hash = $1`, hashKey("old"),
	); err != nil {
		t.Fatal(err)
	}
	n, err := th.Prune(ctx)
	if err != nil || n != 1 {
		t.Fatalf("Prune = %d, %v; want 1", n, err)
	}
	if n, err := th.Attempts(ctx, "fresh"); err != nil || n != 1 {
		t.Errorf("a live window was pruned: Attempts = %d, %v", n, err)
	}
}

func TestThrottle_BeginAttemptAllowsExactlyTheLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := newThrottle(testhelper.BeginTx(t, testPool), 3, time.Hour)

	for i := range 3 {
		if err := th.BeginAttempt(ctx, "a@example.com"); err != nil {
			t.Fatalf("attempt %d refused, want it within the limit: %v", i+1, err)
		}
	}
	if err := th.BeginAttempt(ctx, "a@example.com"); !errors.Is(err, auth.ErrLockedOut) {
		t.Fatalf("attempt 4 = %v, want ErrLockedOut", err)
	}
	if err := th.Reset(ctx, "a@example.com"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := th.BeginAttempt(ctx, "a@example.com"); err != nil {
		t.Errorf("attempt after a reset refused: %v", err)
	}
}

// TestThrottle_RetryAfterIsTheRestOfTheWindow pins the hint a transport turns
// into Retry-After: the window is fixed from the first failure, so the answer
// counts down and never reports a window that is not running.
func TestThrottle_RetryAfterIsTheRestOfTheWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	th := newThrottle(testhelper.BeginTx(t, testPool), 3, time.Hour)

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
	if err := th.Reset(ctx, "r@example.com"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if wait, err := th.RetryAfter(ctx, "r@example.com"); err != nil || wait != 0 {
		t.Fatalf("RetryAfter after a reset = %v, %v; want 0, nil", wait, err)
	}
}
