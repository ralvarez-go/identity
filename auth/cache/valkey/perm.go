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

	"github.com/ralvarezdev/identity/auth"
)

const (
	permKeyPrefix = "perm:"

	// permEpochKey holds a counter bumped by InvalidateAll. Every cached entry
	// records the epoch it was written under and is ignored once the counter
	// moves on, which drops all entries without scanning the keyspace.
	permEpochKey = "permepoch"
)

// PermCache implements auth.PermCachePort backed by Valkey.
// Resolved permission sets are stored as JSON with a configurable TTL. It also
// implements auth.PermCacheInvalidator.
type PermCache struct {
	client valkey.Client
}

// permEntry is the stored value: the permission codes plus the epoch they
// were written under.
type permEntry struct {
	Epoch string   `json:"e"`
	Perms []string `json:"p"`
}

// NewPermCache constructs a PermCache.
func NewPermCache(client valkey.Client) *PermCache {
	return &PermCache{client: client}
}

// epoch reads the current invalidation epoch ("" when never bumped).
func (c *PermCache) epoch(ctx context.Context) (string, error) {
	e, err := c.client.Do(ctx, c.client.B().Get().Key(permEpochKey).Build()).ToString()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return "", nil
		}
		return "", fmt.Errorf("valkey: get perm epoch: %w", err)
	}
	return e, nil
}

// Set stores the resolved permission codes for userID with the given TTL
// (auth.DefaultPermCacheTTL when ttl <= 0; never below one second).
func (c *PermCache) Set(ctx context.Context, userID string, perms []string, ttl time.Duration) error {
	epoch, err := c.epoch(ctx)
	if err != nil {
		return err
	}
	data, err := json.Marshal(permEntry{Epoch: epoch, Perms: perms})
	if err != nil {
		return fmt.Errorf("valkey: marshal perms: %w", err)
	}
	cmd := c.client.B().Set().
		Key(permKeyPrefix + userID).
		Value(string(data)).
		Ex(positiveTTL(ttl, auth.DefaultPermCacheTTL)).
		Build()
	if err := c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: set perms: %w", err)
	}
	return nil
}

// Get retrieves the cached permission codes for userID.
// Returns ok=false on a cache miss (including an entry written before the
// latest InvalidateAll); never returns an error on miss.
func (c *PermCache) Get(ctx context.Context, userID string) (result []string, ok bool, _ error) {
	res := c.client.DoMulti(ctx,
		c.client.B().Get().Key(permEpochKey).Build(),
		c.client.B().Get().Key(permKeyPrefix+userID).Build(),
	)
	epoch, err := res[0].ToString()
	if err != nil && !valkey.IsValkeyNil(err) {
		return nil, false, fmt.Errorf("valkey: get perm epoch: %w", err)
	}
	data, err := res[1].AsBytes()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("valkey: get perms: %w", err)
	}
	var entry permEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		// Entries from before epochs were a bare JSON array: treat as a miss.
		return nil, false, nil //nolint:nilerr // unreadable legacy entry is a cache miss
	}
	if entry.Epoch != epoch {
		return nil, false, nil
	}
	return entry.Perms, true, nil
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

// InvalidateAll implements auth.PermCacheInvalidator by bumping the epoch:
// every entry written before the bump is ignored and expires on its own TTL.
// An entry whose permissions were read from the database just before the bump
// but stored just after it can survive until its TTL, so this is best-effort.
func (c *PermCache) InvalidateAll(ctx context.Context) error {
	if err := c.client.Do(ctx, c.client.B().Incr().Key(permEpochKey).Build()).Error(); err != nil {
		return fmt.Errorf("valkey: invalidate all perms: %w", err)
	}
	return nil
}
