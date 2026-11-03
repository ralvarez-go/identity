package memory

import (
	"context"
	"sync"
	"time"

	"go.ralvarez.dev/identity/v3/auth"
)

// DefaultAttemptWindow is the window an AttemptLimiter uses when the caller
// names none, matching the Valkey and Postgres throttles.
const DefaultAttemptWindow = time.Minute

// Compile-time checks: AttemptLimiter offers the optional counter, incrementer
// and gate extensions. The service consults the first two; the gate is kept for
// callers that want record-first counting (see auth.AttemptGate).
var (
	_ auth.AttemptLimiter        = (*AttemptLimiter)(nil)
	_ auth.AttemptCounter        = (*AttemptLimiter)(nil)
	_ auth.AttemptIncrementer    = (*AttemptLimiter)(nil)
	_ auth.AttemptGate           = (*AttemptLimiter)(nil)
	_ auth.AttemptWindowReporter = (*AttemptLimiter)(nil)
)

// AttemptLimiter counts failed credential attempts per key in process, with
// the semantics of auth/valkey.Throttle and auth/postgres.Throttle: a fixed
// window from the first failure, a lockout once the count reaches max, and a
// reset on success. State is per replica and lost on restart.
type AttemptLimiter struct {
	now    func() time.Time
	counts map[string]attemptWindow
	window time.Duration
	max    int
	mu     sync.Mutex
}

// attemptWindow is one key's counter and the end of its fixed window.
type attemptWindow struct {
	expires time.Time
	count   int
}

// NewAttemptLimiter returns a limiter that locks a key out after maxAttempts
// failures within window. A non-positive window selects DefaultAttemptWindow.
func NewAttemptLimiter(maxAttempts int, window time.Duration) *AttemptLimiter {
	if window <= 0 {
		window = DefaultAttemptWindow
	}

	return &AttemptLimiter{
		counts: make(map[string]attemptWindow),
		now:    time.Now,
		window: window,
		max:    maxAttempts,
	}
}

// Check implements auth.AttemptLimiter.
func (l *AttemptLimiter) Check(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.live(key) >= l.max {
		return auth.ErrLockedOut
	}

	return nil
}

// RecordFailure implements auth.AttemptLimiter.
func (l *AttemptLimiter) RecordFailure(ctx context.Context, key string) error {
	_, err := l.IncrementAttempts(ctx, key)

	return err
}

// IncrementAttempts implements auth.AttemptIncrementer.
func (l *AttemptLimiter) IncrementAttempts(_ context.Context, key string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	n := l.live(key)
	if n == 0 {
		// The window is fixed from the first failure of the run.
		l.counts[key] = attemptWindow{count: 1, expires: l.now().Add(l.window)}

		return 1, nil
	}
	w := l.counts[key]
	w.count = n + 1
	l.counts[key] = w

	return n + 1, nil
}

// BeginAttempt implements auth.AttemptGate: it counts one attempt and reports
// ErrLockedOut when the new count is above the maximum.
func (l *AttemptLimiter) BeginAttempt(ctx context.Context, key string) error {
	n, err := l.IncrementAttempts(ctx, key)
	if err != nil {
		return err
	}
	if n > l.max {
		return auth.ErrLockedOut
	}

	return nil
}

// RetryAfter implements auth.AttemptWindowReporter: the time left in key's
// window, zero when it has none.
func (l *AttemptLimiter) RetryAfter(_ context.Context, key string) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	w, ok := l.counts[key]
	if !ok {
		return 0, nil
	}
	if wait := w.expires.Sub(l.now()); wait > 0 {
		return wait, nil
	}

	return 0, nil
}

// Attempts implements auth.AttemptCounter.
func (l *AttemptLimiter) Attempts(_ context.Context, key string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.live(key), nil
}

// Reset implements auth.AttemptLimiter.
func (l *AttemptLimiter) Reset(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	delete(l.counts, key)

	return nil
}

// live returns the count of an unexpired window and drops an expired one.
// Callers hold the lock.
func (l *AttemptLimiter) live(key string) int {
	w, ok := l.counts[key]
	if !ok {
		return 0
	}
	if !l.now().Before(w.expires) {
		delete(l.counts, key)

		return 0
	}

	return w.count
}
