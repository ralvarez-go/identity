package valkey

import (
	"context"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"

	"github.com/ralvarezdev/identity/auth"
)

const throttleKeyPrefix = "throttle:"

// Throttle implements auth.AttemptLimiter using a Valkey counter with a
// sliding expiry window. Each failure increments the counter; on success the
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
	cmd := t.client.B().Get().Key(throttleKeyPrefix + key).Build()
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

// RecordFailure increments the failure counter for key and refreshes its TTL.
// Both operations are sent in a single pipeline call to minimize round trips.
func (t *Throttle) RecordFailure(ctx context.Context, key string) error {
	k := throttleKeyPrefix + key
	results := t.client.DoMulti(ctx,
		t.client.B().Incr().Key(k).Build(),
		t.client.B().Expire().Key(k).Seconds(int64(t.window.Seconds())).Build(),
	)
	for _, r := range results {
		if e := r.Error(); e != nil {
			return fmt.Errorf("valkey: record failure: %w", e)
		}
	}
	return nil
}

// Reset clears the failure counter for key on a successful authentication.
func (t *Throttle) Reset(ctx context.Context, key string) error {
	cmd := t.client.B().Del().Key(throttleKeyPrefix + key).Build()
	if err := t.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: reset throttle: %w", err)
	}
	return nil
}
