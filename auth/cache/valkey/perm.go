// Package valkey provides Valkey-backed implementations of the auth cache
// ports using the github.com/valkey-io/valkey-go client.
//
// The three types in this package — PermCache, PreAuth, and Throttle —
// are drop-in replacements for the go-redis-based equivalents in the
// parent cache/ package. Wire exactly one set per deployment.
package valkey

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"
)

const permKeyPrefix = "perm:"

// PermCache implements auth.PermCachePort backed by Valkey.
// Resolved permission sets are stored as JSON with a configurable TTL.
type PermCache struct {
	client valkey.Client
}

// NewPermCache constructs a PermCache.
func NewPermCache(client valkey.Client) *PermCache {
	return &PermCache{client: client}
}

// Set stores the resolved permission codes for userID with the given TTL.
func (c *PermCache) Set(ctx context.Context, userID string, perms []string, ttl time.Duration) error {
	data, err := json.Marshal(perms)
	if err != nil {
		return fmt.Errorf("valkey: marshal perms: %w", err)
	}
	cmd := c.client.B().Set().
		Key(permKeyPrefix + userID).
		Value(string(data)).
		Ex(ttl).
		Build()
	if err := c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: set perms: %w", err)
	}
	return nil
}

// Get retrieves the cached permission codes for userID.
// Returns ok=false on a cache miss; never returns an error on miss.
func (c *PermCache) Get(ctx context.Context, userID string) (result []string, ok bool, _ error) {
	cmd := c.client.B().Get().Key(permKeyPrefix + userID).Build()
	data, err := c.client.Do(ctx, cmd).AsBytes()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("valkey: get perms: %w", err)
	}
	var perms []string
	if err := json.Unmarshal(data, &perms); err != nil {
		return nil, false, fmt.Errorf("valkey: unmarshal perms: %w", err)
	}
	return perms, true, nil
}

// Invalidate removes the cached permission set for userID, forcing the next
// call to GetPermissionsForUser to read from the database.
func (c *PermCache) Invalidate(ctx context.Context, userID string) error {
	cmd := c.client.B().Del().Key(permKeyPrefix + userID).Build()
	if err := c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: invalidate perms: %w", err)
	}
	return nil
}
