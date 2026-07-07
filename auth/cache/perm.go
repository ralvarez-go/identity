// Package cache provides Valkey/Redis-backed implementations of the auth
// cache ports: PermCachePort, PreAuthStore, and AttemptLimiter.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const permKeyPrefix = "perm:"

// PermCache implements auth.PermCachePort backed by Valkey/Redis.
type PermCache struct {
	client *redis.Client
}

// NewPermCache constructs a PermCache using the provided Redis client.
func NewPermCache(client *redis.Client) *PermCache {
	return &PermCache{client: client}
}

// Set stores the resolved permission codes for userID with the given TTL.
func (c *PermCache) Set(ctx context.Context, userID string, perms []string, ttl time.Duration) error {
	data, err := json.Marshal(perms)
	if err != nil {
		return fmt.Errorf("cache: marshal perms: %w", err)
	}
	if err := c.client.Set(ctx, permKeyPrefix+userID, data, ttl).Err(); err != nil {
		return fmt.Errorf("cache: set perms: %w", err)
	}
	return nil
}

// Get retrieves the cached permission codes for userID.
// Returns ok=false on a cache miss; never returns an error on miss.
func (c *PermCache) Get(ctx context.Context, userID string) (result []string, ok bool, _ error) {
	data, err := c.client.Get(ctx, permKeyPrefix+userID).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("cache: get perms: %w", err)
	}
	var perms []string
	if err := json.Unmarshal(data, &perms); err != nil {
		return nil, false, fmt.Errorf("cache: unmarshal perms: %w", err)
	}
	return perms, true, nil
}

// Invalidate removes the cached permission set for userID.
func (c *PermCache) Invalidate(ctx context.Context, userID string) error {
	if err := c.client.Del(ctx, permKeyPrefix+userID).Err(); err != nil {
		return fmt.Errorf("cache: invalidate perms: %w", err)
	}
	return nil
}
