package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/ralvarezdev/identity/auth"
)

const throttleKeyPrefix = "throttle:"

// Throttle implements auth.AttemptLimiter using a Redis counter with a
// sliding expiry window. Each failure increments the counter; on success
// the key is deleted. A lockout is enforced when the count reaches max.
type Throttle struct {
	client *redis.Client
	max    int
	window time.Duration
}

// NewThrottle constructs a Throttle. maxAttempts is the number of failures allowed
// within window before ErrLockedOut is returned by Check.
func NewThrottle(client *redis.Client, maxAttempts int, window time.Duration) *Throttle {
	return &Throttle{client: client, max: maxAttempts, window: window}
}

// Check returns auth.ErrLockedOut when the failure count for key has reached
// the configured threshold.
func (t *Throttle) Check(ctx context.Context, key string) error {
	count, err := t.client.Get(ctx, throttleKeyPrefix+key).Int()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("cache: check throttle: %w", err)
	}
	if count >= t.max {
		return auth.ErrLockedOut
	}
	return nil
}

// RecordFailure increments the failure counter for key and refreshes its TTL.
func (t *Throttle) RecordFailure(ctx context.Context, key string) error {
	k := throttleKeyPrefix + key
	pipe := t.client.TxPipeline()
	pipe.Incr(ctx, k)
	pipe.Expire(ctx, k, t.window)
	_, err := pipe.Exec(ctx)
	if err != nil {
		return fmt.Errorf("cache: record failure: %w", err)
	}
	return nil
}

// Reset clears the failure counter for key on a successful login.
func (t *Throttle) Reset(ctx context.Context, key string) error {
	if err := t.client.Del(ctx, throttleKeyPrefix+key).Err(); err != nil {
		return fmt.Errorf("cache: reset throttle: %w", err)
	}
	return nil
}
