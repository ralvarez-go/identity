package identity

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.ralva.dev/lib/ratelimit"
	ratelimitmemory "go.ralva.dev/lib/ratelimit/memory"
)

// PATRateLimiter spends one request from a personal access token's budget. A
// deployment supplies a shared one (ratelimit/valkey, as the login limiter
// does) so every replica sees the same budget; NewMemoryPATLimiter is the
// single-process default. A limiter that errors lets the request through, as
// the flow limiters do, because an outage of the store must not authenticate
// nobody.
type PATRateLimiter interface {
	// Allow reports whether tokenID may spend one request, and an error when
	// the limiter could not decide.
	Allow(ctx context.Context, tokenID string, perMinute int) (bool, error)
}

// memoryPATLimiter keeps one bucket per budget in this process.
type memoryPATLimiter struct {
	budgets map[int]*ratelimitmemory.Limiter
	mu      sync.Mutex
}

// WithPATRateLimiter sets the limiter that spends a token's per-minute budget.
// Without one the budget on the row is recorded and not enforced.
func WithPATRateLimiter(limiter PATRateLimiter) Option {
	return func(cfg *Config) {
		cfg.PATRateLimiter = limiter
	}
}

// NewMemoryPATLimiter returns a limiter that keeps each token's budget in this
// process. It is enough for a single replica; a deployment with several uses a
// shared limiter instead.
func NewMemoryPATLimiter() PATRateLimiter { //nolint:ireturn // the constructor returns the port
	return &memoryPATLimiter{budgets: make(map[int]*ratelimitmemory.Limiter)}
}

// Allow implements PATRateLimiter.
func (l *memoryPATLimiter) Allow(ctx context.Context, tokenID string, perMinute int) (bool, error) {
	limiter, err := l.limiterFor(perMinute)
	if err != nil {
		return false, err
	}
	result, err := limiter.Allow(ctx, "pat:"+tokenID)
	if err != nil {
		return false, fmt.Errorf("app: pat rate limiter: %w", err)
	}

	return result.Allowed, nil
}

// limiterFor returns the bucket for a budget, creating it on first use.
func (l *memoryPATLimiter) limiterFor(perMinute int) (*ratelimitmemory.Limiter, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if limiter, ok := l.budgets[perMinute]; ok {
		return limiter, nil
	}
	limiter, err := ratelimitmemory.New(ratelimit.PerWindow(perMinute, time.Minute))
	if err != nil {
		return nil, fmt.Errorf("app: pat rate limiter: %w", err)
	}
	l.budgets[perMinute] = limiter

	return limiter, nil
}
