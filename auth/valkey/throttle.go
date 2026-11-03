package valkey

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/valkey-io/valkey-go"

	"go.ralvarez.dev/identity/v3/auth"
)

// recordFailureScript increments the counter and arms the expiry only when
// the window starts (INCR returned 1) or when a key somehow has no TTL, so the
// window is fixed from the first failure and repeated failures cannot extend
// it. Running it as one script leaves no window in which a crash could strand
// a counter without a TTL.
var recordFailureScript = valkey.NewLuaScript(`
local n = redis.call('INCR', KEYS[1])
if n == 1 or redis.call('TTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return n`)

// Compile-time checks: the optional capabilities this adapter offers.
var (
	_ auth.AttemptLimiter        = (*Throttle)(nil)
	_ auth.AttemptCounter        = (*Throttle)(nil)
	_ auth.AttemptIncrementer    = (*Throttle)(nil)
	_ auth.AttemptGate           = (*Throttle)(nil)
	_ auth.AttemptWindowReporter = (*Throttle)(nil)
)

// Throttle implements auth.AttemptLimiter (and auth.AttemptCounter,
// auth.AttemptIncrementer, auth.AttemptGate and auth.AttemptWindowReporter) using a
// Valkey counter with a fixed expiry window. Each failure increments the counter; on success the
// key is deleted. A lockout is enforced when the count reaches max.
type Throttle struct {
	client valkey.Client
	max    int
	window time.Duration
}

// NewThrottle constructs a Throttle. maxAttempts is the number of failures allowed
// within window before auth.ErrLockedOut is returned by Check.
func NewThrottle(client valkey.Client, maxAttempts int, window time.Duration) *Throttle {
	return &Throttle{client: client, max: maxAttempts, window: window}
}

// Check returns auth.ErrLockedOut when the failure count for key has reached
// the configured threshold. Returns nil when attempts are within limit.
func (t *Throttle) Check(ctx context.Context, key string) error {
	cmd := t.client.B().Get().Key(throttleKey(key)).Build()
	val, err := t.client.Do(ctx, cmd).AsInt64()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil // no counter yet — not locked out
		}
		return fmt.Errorf("valkey: check throttle: %w", err)
	}
	if int(val) >= t.max {
		return auth.ErrLockedOut
	}
	return nil
}

// RecordFailure increments the failure counter for key. The counter expires
// one window after the first failure (a fixed window, not a sliding one).
func (t *Throttle) RecordFailure(ctx context.Context, key string) error {
	secs := int64(positiveTTL(t.window, time.Minute) / time.Second)
	err := recordFailureScript.Exec(ctx, t.client,
		[]string{throttleKey(key)}, []string{strconv.FormatInt(secs, 10)}).Error()
	if err != nil {
		return fmt.Errorf("valkey: record failure: %w", err)
	}
	return nil
}

// IncrementAttempts implements auth.AttemptIncrementer: it atomically
// increments the counter for key (arming the window on the first attempt) and
// returns the new count.
func (t *Throttle) IncrementAttempts(ctx context.Context, key string) (int, error) {
	secs := int64(positiveTTL(t.window, time.Minute) / time.Second)
	n, err := recordFailureScript.Exec(ctx, t.client,
		[]string{throttleKey(key)}, []string{strconv.FormatInt(secs, 10)}).AsInt64()
	if err != nil {
		return 0, fmt.Errorf("valkey: increment attempts: %w", err)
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

// RetryAfter implements auth.AttemptWindowReporter: the TTL left on key, zero
// when it has none.
func (t *Throttle) RetryAfter(ctx context.Context, key string) (time.Duration, error) {
	ms, err := t.client.Do(ctx, t.client.B().Pttl().Key(throttleKey(key)).Build()).AsInt64()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return 0, nil
		}

		return 0, fmt.Errorf("valkey: retry after: %w", err)
	}
	if ms <= 0 { // -1 no expiry, -2 no key
		return 0, nil
	}

	return time.Duration(ms) * time.Millisecond, nil
}

// Attempts implements auth.AttemptCounter: the failures recorded for key in
// the current window (0 when none).
func (t *Throttle) Attempts(ctx context.Context, key string) (int, error) {
	val, err := t.client.Do(ctx, t.client.B().Get().Key(throttleKey(key)).Build()).AsInt64()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("valkey: get throttle attempts: %w", err)
	}
	return int(val), nil
}

// Reset clears the failure counter for key on a successful authentication.
func (t *Throttle) Reset(ctx context.Context, key string) error {
	cmd := t.client.B().Del().Key(throttleKey(key)).Build()
	if err := t.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: reset throttle: %w", err)
	}
	return nil
}
