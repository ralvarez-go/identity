// Package valkey provides Valkey-backed implementations of the auth cache
// ports using the github.com/valkey-io/valkey-go client.
//
// The types in this package are the Valkey-backed implementations of the
// auth cache ports. Wire exactly one cache set per deployment.
package valkey

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/valkey-io/valkey-go"

	"go.ralva.dev/identity/v3/auth"
)

const (
	// DefaultPermVersionTTL is the default lifetime of the per-user permission
	// version keys. They only have to outlive one database read between
	// GetWithEpoch and SetIfEpoch; NewPermCacheWithVersionTTL changes it.
	DefaultPermVersionTTL = 24 * time.Hour

	// permEpochSep joins the global epoch and the user version in the opaque
	// epoch token handed to callers.
	permEpochSep = "|"
)

// setIfEpochScript writes KEYS[3] only while the global epoch (KEYS[1]) and
// the user's version (KEYS[2]) still equal ARGV[1] and ARGV[2]. Returns 1 when
// it wrote, 0 when an invalidation intervened.
var setIfEpochScript = valkey.NewLuaScript(`
if (redis.call('GET', KEYS[1]) or '') ~= ARGV[1] then return 0 end
if (redis.call('GET', KEYS[2]) or '') ~= ARGV[2] then return 0 end
redis.call('SET', KEYS[3], ARGV[3], 'EX', ARGV[4])
return 1`)

// invalidateUserScript bumps the user's version and drops the cached entry in
// one step, so no Set that captured the old version can land afterwards.
var invalidateUserScript = valkey.NewLuaScript(`
redis.call('INCR', KEYS[1])
redis.call('EXPIRE', KEYS[1], ARGV[1])
redis.call('DEL', KEYS[2])
return 1`)

// PermCache implements auth.PermCachePort (and auth.PermCacheEpoch) backed by Valkey.
// Resolved permission sets are stored as JSON with a configurable TTL. It also
// implements auth.PermCacheInvalidator.
type PermCache struct {
	client     valkey.Client
	versionTTL time.Duration
}

// permEntry is the stored value: the permission codes plus the epoch they
// were written under.
type permEntry struct {
	Epoch string   `json:"e"`
	Perms []string `json:"p"`
}

// permReplies names the slots of a DoMulti reply from the perm cache: the
// global epoch, the user's version and the stored entry.
type permReplies struct {
	epoch   valkey.ValkeyResult
	version valkey.ValkeyResult
	perms   valkey.ValkeyResult
}

func getWithEpochReplies(res []valkey.ValkeyResult) permReplies {
	return permReplies{epoch: res[0], version: res[1], perms: res[2]}
}

func getReplies(res []valkey.ValkeyResult) permReplies {
	return permReplies{epoch: res[0], perms: res[1]}
}

// NewPermCache constructs a PermCache whose invalidation version keys live
// DefaultPermVersionTTL.
func NewPermCache(client valkey.Client) *PermCache {
	return NewPermCacheWithVersionTTL(client, DefaultPermVersionTTL)
}

// NewPermCacheWithVersionTTL is NewPermCache with a custom lifetime for the
// invalidation version keys (DefaultPermVersionTTL when ttl is not positive).
// They only have to outlive one database read between GetWithEpoch and
// SetIfEpoch, so a deployment that wants them shorter can say so.
func NewPermCacheWithVersionTTL(client valkey.Client, ttl time.Duration) *PermCache {
	if ttl <= 0 {
		ttl = DefaultPermVersionTTL
	}

	return &PermCache{client: client, versionTTL: ttl}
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
		Key(permKey(userID)).
		Value(string(data)).
		Ex(positiveTTL(ttl, auth.DefaultPermCacheTTL)).
		Build()
	if err := c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("valkey: set perms: %w", err)
	}
	return nil
}

// GetWithEpoch implements auth.PermCacheEpoch. The returned epoch combines the
// global epoch (InvalidateAll) and the user's version (Invalidate); it is
// returned on a miss too, for SetIfEpoch.
func (c *PermCache) GetWithEpoch(ctx context.Context, userID string) (result []string, ok bool, epoch string, _ error) {
	replies := getWithEpochReplies(c.client.DoMulti(ctx,
		c.client.B().Get().Key(permEpochKey).Build(),
		c.client.B().Get().Key(permVersionKey(userID)).Build(),
		c.client.B().Get().Key(permKey(userID)).Build(),
	))
	global, err := replies.epoch.ToString()
	if err != nil && !valkey.IsValkeyNil(err) {
		return nil, false, "", fmt.Errorf("valkey: get perm epoch: %w", err)
	}
	version, err := replies.version.ToString()
	if err != nil && !valkey.IsValkeyNil(err) {
		return nil, false, "", fmt.Errorf("valkey: get perm version: %w", err)
	}
	epoch = global + permEpochSep + version
	data, err := replies.perms.AsBytes()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, false, epoch, nil
		}
		return nil, false, "", fmt.Errorf("valkey: get perms: %w", err)
	}
	var entry permEntry
	if err := json.Unmarshal(data, &entry); err != nil || entry.Epoch != global {
		return nil, false, epoch, nil //nolint:nilerr // unreadable or stale entry is a cache miss
	}
	return entry.Perms, true, epoch, nil
}

// SetIfEpoch implements auth.PermCacheEpoch: a Lua compare-and-set that stores
// perms only while neither InvalidateAll nor Invalidate(userID) has run since
// epoch was read. It reports whether the value was stored.
func (c *PermCache) SetIfEpoch(
	ctx context.Context,
	userID string,
	perms []string,
	ttl time.Duration,
	epoch string,
) (bool, error) {
	global, version, found := strings.Cut(epoch, permEpochSep)
	if !found {
		return false, nil // not a token from GetWithEpoch
	}
	data, err := json.Marshal(permEntry{Epoch: global, Perms: perms})
	if err != nil {
		return false, fmt.Errorf("valkey: marshal perms: %w", err)
	}
	secs := int64(positiveTTL(ttl, auth.DefaultPermCacheTTL) / time.Second)
	n, err := setIfEpochScript.Exec(ctx, c.client,
		[]string{permEpochKey, permVersionKey(userID), permKey(userID)},
		[]string{global, version, string(data), strconv.FormatInt(secs, 10)}).AsInt64()
	if err != nil {
		return false, fmt.Errorf("valkey: set perms if epoch: %w", err)
	}
	return n == 1, nil
}

// Get retrieves the cached permission codes for userID.
// Returns ok=false on a cache miss (including an entry written before the
// latest InvalidateAll); never returns an error on miss.
func (c *PermCache) Get(ctx context.Context, userID string) (result []string, ok bool, _ error) {
	replies := getReplies(c.client.DoMulti(ctx,
		c.client.B().Get().Key(permEpochKey).Build(),
		c.client.B().Get().Key(permKey(userID)).Build(),
	))
	epoch, err := replies.epoch.ToString()
	if err != nil && !valkey.IsValkeyNil(err) {
		return nil, false, fmt.Errorf("valkey: get perm epoch: %w", err)
	}
	data, err := replies.perms.AsBytes()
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
//
// It also bumps the user's version, so a SetIfEpoch that captured its epoch
// before this call is rejected instead of re-caching a stale set.
func (c *PermCache) Invalidate(ctx context.Context, userID string) error {
	err := invalidateUserScript.Exec(ctx, c.client,
		[]string{permVersionKey(userID), permKey(userID)},
		[]string{strconv.FormatInt(int64(c.versionTTL/time.Second), 10)}).Error()
	if err != nil {
		return fmt.Errorf("valkey: invalidate perms: %w", err)
	}
	return nil
}

// InvalidateAll implements auth.PermCacheInvalidator by bumping the epoch:
// every entry written before the bump is ignored and expires on its own TTL.
// Through the plain Set an entry read from the database just before the bump
// but stored just after it can survive until its TTL; SetIfEpoch (used by the
// service) closes that window.
func (c *PermCache) InvalidateAll(ctx context.Context) error {
	if err := c.client.Do(ctx, c.client.B().Incr().Key(permEpochKey).Build()).Error(); err != nil {
		return fmt.Errorf("valkey: invalidate all perms: %w", err)
	}
	return nil
}
