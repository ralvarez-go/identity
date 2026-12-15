package auth

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestConcurrentCorrectSignInsAreNotRefused is the regression this exists for: a
// burst of sign-ins carrying the right password used to be charged to the
// address's attempt budget, so the ones above the limit were refused with
// ErrLockedOut. Only failures count now.
func TestConcurrentCorrectSignInsAreNotRefused(t *testing.T) {
	t.Parallel()
	// The fake hasher sleeps to widen the race window; the bubble's clock
	// is virtual, so the overlap costs no wall time.
	synctest.Test(t, func(t *testing.T) {

		r := newRig(Config{}, activeUser("u1")) //nolint:exhaustruct // defaults for the rest
		r.limiter.max = 5
		// Overlap the hashes: without the per-key slot the burst would trip the
		// counter the way it does in production.
		r.hasher.delay = 2 * time.Millisecond

		const clients = 16

		var (
			wg       sync.WaitGroup
			refused  atomic.Int32
			firstErr atomic.Value
		)
		for range clients {
			wg.Go(func() {
				//nolint:exhaustruct // only the address and the IP matter
				if _, err := r.svc.Authenticate(
					t.Context(), "u1@x.io", "pw", DeviceInfo{IP: "203.0.113.7"},
				); err != nil {
					refused.Add(1)
					firstErr.CompareAndSwap(nil, err)
				}
			})
		}
		wg.Wait()

		if n := refused.Load(); n != 0 {
			t.Fatalf("%d of %d correct sign-ins were refused (first: %v)", n, clients, firstErr.Load())
		}
		attempts, err := r.limiter.Attempts(t.Context(), loginKey(t.Context(), "u1@x.io", "203.0.113.7"))
		if err != nil {
			t.Fatalf("attempts: %v", err)
		}
		if attempts != 0 {
			t.Fatalf("the budget holds %d after successful sign-ins, want 0", attempts)
		}
	})
}

// TestConcurrentWrongGuessesStopAtTheMaximum is the other half: serializing the
// attempts keeps parallel guessing inside the limit, so the security property the
// record-first gate provided does not disappear with it.
func TestConcurrentWrongGuessesStopAtTheMaximum(t *testing.T) {
	t.Parallel()
	// The fake hasher sleeps to widen the race window; the bubble's clock
	// is virtual, so the overlap costs no wall time.
	synctest.Test(t, func(t *testing.T) {

		r := newRig(Config{}, activeUser("u1")) //nolint:exhaustruct // defaults for the rest
		r.limiter.max = 5
		r.hasher.delay = time.Millisecond

		const (
			guesses = 20
			limit   = 5
		)

		var (
			wg       sync.WaitGroup
			mu       sync.Mutex
			wrong    int
			locked   int
			unexpect []error
		)
		for range guesses {
			wg.Go(func() {
				//nolint:exhaustruct // only the address and the IP matter
				_, err := r.svc.Authenticate(t.Context(), "u1@x.io", "not-the-password", DeviceInfo{IP: "203.0.113.7"})
				mu.Lock()
				defer mu.Unlock()
				switch {
				case errors.Is(err, ErrInvalidCredentials):
					wrong++
				case errors.Is(err, ErrLockedOut):
					locked++
				default:
					unexpect = append(unexpect, err)
				}
			})
		}
		wg.Wait()

		if len(unexpect) != 0 {
			t.Fatalf("unexpected failures: %v", unexpect)
		}
		if wrong != limit {
			t.Fatalf("%d guesses were verified, want exactly %d: the burst went past the limit", wrong, limit)
		}
		if locked != guesses-limit {
			t.Fatalf("%d refusals, want %d", locked, guesses-limit)
		}
	})
}

// TestASpentBudgetRefusesEvenTheRightPassword keeps the lockout meaningful: once
// the failures are in, a correct password waits for the window.
func TestASpentBudgetRefusesEvenTheRightPassword(t *testing.T) {
	t.Parallel()

	r := newRig(Config{}, activeUser("u1")) //nolint:exhaustruct // defaults for the rest
	r.limiter.max = 3

	for range 3 {
		//nolint:exhaustruct // only the address and the IP matter
		_, err := r.svc.Authenticate(t.Context(), "u1@x.io", "wrong", DeviceInfo{IP: "203.0.113.7"})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt: %v, want ErrInvalidCredentials", err)
		}
	}

	//nolint:exhaustruct // only the address and the IP matter
	_, err := r.svc.Authenticate(t.Context(), "u1@x.io", "pw", DeviceInfo{IP: "203.0.113.7"})
	if !errors.Is(err, ErrLockedOut) {
		t.Fatalf("a spent budget answered %v, want ErrLockedOut", err)
	}
}

// TestAnotherClientIPHasItsOwnBudget keeps one address on a shared NAT from
// locking out the same account elsewhere.
func TestAnotherClientIPHasItsOwnBudget(t *testing.T) {
	t.Parallel()

	r := newRig(Config{}, activeUser("u1")) //nolint:exhaustruct // defaults for the rest
	r.limiter.max = 1

	//nolint:exhaustruct // only the address and the IP matter
	_, err := r.svc.Authenticate(t.Context(), "u1@x.io", "wrong", DeviceInfo{IP: "203.0.113.7"})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first failure: %v", err)
	}
	//nolint:exhaustruct // only the address and the IP matter
	if _, err := r.svc.Authenticate(t.Context(), "u1@x.io", "pw", DeviceInfo{IP: "198.51.100.9"}); err != nil {
		t.Fatalf("another address was refused: %v", err)
	}
}

// TestALockoutSaysHowLongToWait keeps the hint transport layers turn into a
// Retry-After: the window the limiter reports, not a guess.
func TestALockoutSaysHowLongToWait(t *testing.T) {
	t.Parallel()

	r := newRig(Config{}, activeUser("u1")) //nolint:exhaustruct // defaults for the rest
	r.limiter.max = 1
	r.limiter.retryFor = 42 * time.Second

	//nolint:exhaustruct // only the address and the IP matter
	_, err := r.svc.Authenticate(t.Context(), "u1@x.io", "wrong", DeviceInfo{IP: "203.0.113.7"})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first failure: %v", err)
	}

	//nolint:exhaustruct // only the address and the IP matter
	_, err = r.svc.Authenticate(t.Context(), "u1@x.io", "pw", DeviceInfo{IP: "203.0.113.7"})
	if !errors.Is(err, ErrLockedOut) {
		t.Fatalf("err = %v, want ErrLockedOut", err)
	}

	var locked *LockedOutError
	if !errors.As(err, &locked) {
		t.Fatalf("err = %v, want a LockedOutError carrying the wait", err)
	}
	if locked.RetryAfter() != 42*time.Second {
		t.Fatalf("RetryAfter = %s, want 42s", locked.RetryAfter())
	}
}
