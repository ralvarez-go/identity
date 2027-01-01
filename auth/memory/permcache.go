package memory

import (
	"context"
	"sync"
	"time"

	"go.ralva.dev/identity/v3/auth"
)

// PermCache implements the cache port and its optional extensions.
var (
	_ auth.PermCachePort        = (*PermCache)(nil)
	_ auth.PermCacheEpoch       = (*PermCache)(nil)
	_ auth.PermCacheInvalidator = (*PermCache)(nil)
)

// digits are the decimal digits epochString encodes the epoch with.
const digits = "0123456789"

// PermCache implements auth.PermCachePort and the optional invalidate-all and
// epoch extensions, so a stale set read before an invalidation is never stored
// after it.
type PermCache struct {
	sets  *ttlMap[[]string]
	epoch uint64
	mu    sync.Mutex
}

// NewPermCache returns an empty cache.
func NewPermCache() *PermCache {
	return &PermCache{sets: newTTLMap[[]string]()}
}

// Get implements auth.PermCachePort.
func (p *PermCache) Get(_ context.Context, key string) (perms []string, ok bool, err error) {
	perms, ok = p.sets.get(key)

	return perms, ok, nil
}

// Set implements auth.PermCachePort.
func (p *PermCache) Set(_ context.Context, key string, perms []string, ttl time.Duration) error {
	p.sets.set(key, append([]string(nil), perms...), ttl)

	return nil
}

// Invalidate implements auth.PermCachePort.
func (p *PermCache) Invalidate(_ context.Context, key string) error {
	p.mu.Lock()
	p.epoch++
	p.mu.Unlock()
	p.sets.delete(key)

	return nil
}

// InvalidateAll implements auth.PermCacheInvalidator.
func (p *PermCache) InvalidateAll(_ context.Context) error {
	p.mu.Lock()
	p.epoch++
	p.mu.Unlock()
	p.sets.mu.Lock()
	clear(p.sets.items)
	p.sets.mu.Unlock()

	return nil
}

// GetWithEpoch implements auth.PermCacheEpoch.
func (p *PermCache) GetWithEpoch(_ context.Context, key string) (perms []string, ok bool, epoch string, err error) {
	perms, ok = p.sets.get(key)

	return perms, ok, p.currentEpoch(), nil
}

// SetIfEpoch implements auth.PermCacheEpoch: it stores only while no
// invalidation has happened since the epoch was read.
func (p *PermCache) SetIfEpoch(
	_ context.Context,
	key string,
	perms []string,
	ttl time.Duration,
	epoch string,
) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if epochString(p.epoch) != epoch {
		return false, nil
	}
	p.sets.set(key, append([]string(nil), perms...), ttl)

	return true, nil
}

func (p *PermCache) currentEpoch() string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return epochString(p.epoch)
}

func epochString(n uint64) string {
	if n == 0 {
		return "0"
	}

	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n%10]
		n /= 10
	}

	return string(buf[i:])
}
