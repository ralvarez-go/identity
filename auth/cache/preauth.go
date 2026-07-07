package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const preAuthKeyPrefix = "preauth:"

// PreAuth implements auth.PreAuthStore backed by Valkey/Redis.
// Tokens are raw (not hashed) because they are short-lived and consumed once.
type PreAuth struct {
	client *redis.Client
}

// NewPreAuth constructs a PreAuth store using the provided Redis client.
func NewPreAuth(client *redis.Client) *PreAuth {
	return &PreAuth{client: client}
}

// Set stores token → userID with the given TTL.
func (c *PreAuth) Set(ctx context.Context, token, userID string, ttl time.Duration) error {
	if err := c.client.Set(ctx, preAuthKeyPrefix+token, userID, ttl).Err(); err != nil {
		return fmt.Errorf("cache: set pre-auth: %w", err)
	}
	return nil
}

// Get retrieves the userID mapped to token. Returns ok=false on miss.
func (c *PreAuth) Get(ctx context.Context, token string) (userID string, ok bool, _ error) {
	id, err := c.client.Get(ctx, preAuthKeyPrefix+token).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("cache: get pre-auth: %w", err)
	}
	return id, true, nil
}

// Delete removes token from the store, consuming it.
func (c *PreAuth) Delete(ctx context.Context, token string) error {
	if err := c.client.Del(ctx, preAuthKeyPrefix+token).Err(); err != nil {
		return fmt.Errorf("cache: delete pre-auth: %w", err)
	}
	return nil
}
