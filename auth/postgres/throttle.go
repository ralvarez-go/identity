package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralvarez.dev/identity/v3/auth"
	adb "go.ralvarez.dev/identity/v3/auth/postgres/db"
)

// DefaultThrottleWindow is the failure window NewThrottle uses when window is
// not positive. It matches the Valkey throttle's fallback.
const DefaultThrottleWindow = time.Minute

var (
	_ auth.AttemptLimiter        = (*Throttle)(nil)
	_ auth.AttemptCounter        = (*Throttle)(nil)
	_ auth.AttemptIncrementer    = (*Throttle)(nil)
	_ auth.AttemptGate           = (*Throttle)(nil)
	_ auth.AttemptWindowReporter = (*Throttle)(nil)
)

// Throttle implements auth.AttemptLimiter (and auth.AttemptCounter,
// auth.AttemptIncrementer and auth.AttemptGate) on the auth_attempts table, for deployments that
// have Postgres but no Valkey. It has the Valkey throttle's semantics: a fixed
// window from the first failure, a lockout once the count reaches max, and a
// reset on success. Unlike an in-memory limiter its counters survive a restart
// and are shared by every replica.
//
// Keys are stored as SHA-256 hashes, so the table does not list the addresses
// someone tried. Expired windows are replaced on the next failure of the same
// key; call Prune periodically to drop the ones that are never hit again.
type Throttle struct {
	q      *adb.Queries
	max    int
	window time.Duration
}

// NewThrottle constructs a Throttle. maxAttempts is the number of failures
// allowed within window before Check returns auth.ErrLockedOut. pool must
// have grants on the auth_attempts table.
func NewThrottle(pool *pgxpool.Pool, maxAttempts int, window time.Duration) *Throttle {
	return newThrottle(pool, maxAttempts, window)
}

func newThrottle(db adb.DBTX, maxAttempts int, window time.Duration) *Throttle {
	if window <= 0 {
		window = DefaultThrottleWindow
	}

	return &Throttle{q: adb.New(db), max: maxAttempts, window: window}
}

// Check returns auth.ErrLockedOut when the failure count for key has reached
// the threshold, and nil while attempts are within it.
func (t *Throttle) Check(ctx context.Context, key string) error {
	n, err := t.Attempts(ctx, key)
	if err != nil {
		return err
	}
	if n >= t.max {
		return auth.ErrLockedOut
	}

	return nil
}

// RecordFailure counts one failure for key. The window is fixed from the first
// failure, so repeated failures cannot extend a lockout.
func (t *Throttle) RecordFailure(ctx context.Context, key string) error {
	_, err := t.IncrementAttempts(ctx, key)

	return err
}

// IncrementAttempts implements auth.AttemptIncrementer: it atomically counts
// one attempt for key, starting a new window when the last one has run out, and
// returns the resulting count.
func (t *Throttle) IncrementAttempts(ctx context.Context, key string) (int, error) {
	n, err := t.q.IncrementAuthAttempts(ctx, adb.IncrementAuthAttemptsParams{
		KeyHash:    hashKey(key),
		WindowSecs: t.window.Seconds(),
	})
	if err != nil {
		return 0, fmt.Errorf("postgres: increment attempts: %w", err)
	}

	return int(n), nil
}

// BeginAttempt implements auth.AttemptGate: it atomically counts one attempt
// for key and returns auth.ErrLockedOut when the count is above the maximum.
func (t *Throttle) BeginAttempt(ctx context.Context, key string) error {
	n, err := t.IncrementAttempts(ctx, key)
	if err != nil {
		return err
	}
	if n > t.max {
		return auth.ErrLockedOut
	}

	return nil
}

// Attempts implements auth.AttemptCounter: the failures counted for key in the
// current window, 0 when there are none.
func (t *Throttle) Attempts(ctx context.Context, key string) (int, error) {
	n, err := t.q.GetAuthAttempts(ctx, adb.GetAuthAttemptsParams{
		KeyHash:    hashKey(key),
		WindowSecs: t.window.Seconds(),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("postgres: get attempts: %w", err)
	}

	return int(n), nil
}

// RetryAfter implements auth.AttemptWindowReporter: the time left in key's
// window, zero when it has none.
func (t *Throttle) RetryAfter(ctx context.Context, key string) (time.Duration, error) {
	secs, err := t.q.AuthAttemptRetryAfter(ctx, adb.AuthAttemptRetryAfterParams{
		KeyHash:    hashKey(key),
		WindowSecs: t.window.Seconds(),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil
		}

		return 0, fmt.Errorf("postgres: retry after: %w", err)
	}
	if secs <= 0 {
		return 0, nil
	}

	return time.Duration(secs * float64(time.Second)), nil
}

// Reset clears the failure counter for key, on a successful authentication.
func (t *Throttle) Reset(ctx context.Context, key string) error {
	if err := t.q.DeleteAuthAttempts(ctx, hashKey(key)); err != nil {
		return fmt.Errorf("postgres: reset attempts: %w", err)
	}

	return nil
}

// Prune deletes the windows that have run out and returns how many it dropped.
// Nothing depends on it for correctness: an expired window is never counted.
func (t *Throttle) Prune(ctx context.Context) (int64, error) {
	n, err := t.q.PruneAuthAttempts(ctx, t.window.Seconds())
	if err != nil {
		return 0, fmt.Errorf("postgres: prune attempts: %w", err)
	}

	return n, nil
}

func hashKey(key string) []byte {
	sum := sha256.Sum256([]byte(key))

	return sum[:]
}
