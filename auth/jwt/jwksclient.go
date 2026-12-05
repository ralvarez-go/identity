package jwt

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// maxJWKSBytes bounds the JWKS response a client will read.
const maxJWKSBytes = 1 << 20

// defaultJWKSTimeout bounds one JWKS fetch when no HTTP client is supplied.
const defaultJWKSTimeout = 5 * time.Second

// jwksRefreshTimeout is the ceiling of one refresh. It runs apart from the
// callers waiting for it, so something else must end it; an HTTPClient timeout
// shorter than this still applies.
const jwksRefreshTimeout = 30 * time.Second

// defaultJWKSMaxStale is how long a cached set keeps verifying tokens while the
// issuer cannot be reached, when JWKSClientConfig.MaxStale is zero.
const defaultJWKSMaxStale = 24 * time.Hour

// JWKSClient implements KeySource.
var _ KeySource = (*JWKSClient)(nil)

// JWKSClientConfig configures a JWKSClient.
type JWKSClientConfig struct {
	// HTTPClient fetches the document. Nil means a client with a 5s timeout.
	HTTPClient *http.Client
	// URL is the issuer's JWKS endpoint.
	URL string
	// TTL is how long a fetched set is trusted before it is refreshed.
	// Zero means 10 minutes.
	TTL time.Duration
	// MinRefresh is the shortest gap between two fetches, so a stream of
	// tokens with unknown key ids cannot hammer the issuer. Zero means 30s.
	MinRefresh time.Duration
	// MaxStale is how long the cached set may keep verifying tokens after the
	// last successful fetch while refreshes are failing. Past it Key fails
	// closed (reports no key), so a revoked or rotated-out signing key cannot
	// be honored forever by a verifier that lost its issuer. A short outage
	// is unaffected: the cache keeps serving until MaxStale. Zero means 24
	// hours; a negative value disables the limit (cache served indefinitely).
	MaxStale time.Duration
}

// JWKSClient is a KeySource that fetches and caches an issuer's JWKS. A token
// with an unknown kid triggers one rate-limited refresh, which is how a key
// rotation reaches a verifier without a restart.
type JWKSClient struct {
	fetchedAt  time.Time
	lastOK     time.Time
	now        func() time.Time
	keys       StaticVerificationKeys
	inflight   chan struct{} // closed when the running refresh ends; nil when idle
	client     *http.Client
	url        string
	ttl        time.Duration
	minRefresh time.Duration
	maxStale   time.Duration
	mu         sync.Mutex
	failing    bool
}

// NewJWKSClient returns a client for cfg.URL.
func NewJWKSClient(cfg JWKSClientConfig) (*JWKSClient, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("%w: a JWKS URL is required", ErrNoKeySource)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultJWKSTimeout} //nolint:exhaustruct // only the timeout matters
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	minRefresh := cfg.MinRefresh
	if minRefresh <= 0 {
		minRefresh = 30 * time.Second
	}

	maxStale := cfg.MaxStale
	if maxStale == 0 {
		maxStale = defaultJWKSMaxStale
	}

	return &JWKSClient{
		client: client, url: cfg.URL, ttl: ttl, minRefresh: minRefresh, maxStale: maxStale, now: time.Now,
	}, nil
}

// Key returns the Ed25519 public key for kid; a kid of another algorithm is not
// reported. See VerificationKey.
func (c *JWKSClient) Key(ctx context.Context, kid string) (ed25519.PublicKey, bool) {
	key, ok := c.VerificationKey(ctx, kid)
	if !ok {
		return nil, false
	}
	pub, ok := key.Key.(ed25519.PublicKey)

	return pub, ok
}

// VerificationKey returns the key of any vetted algorithm for kid, refreshing the
// cached set when it is stale or does not contain kid (subject to MinRefresh). A
// fetch failure with a cached set falls back to the cache, so a brief issuer
// outage does not log everyone out, but only until MaxStale has passed since the
// last successful fetch: after that the cache is no longer trusted and no key is
// reported.
//
// One refresh runs at a time, detached from ctx: a caller that gives up stops
// waiting and is answered from the cache, and the refresh goes on for the rest.
func (c *JWKSClient) VerificationKey(ctx context.Context, kid string) (VerificationKey, bool) {
	key, ok, wait := c.lookup(ctx, kid)
	if wait == nil {
		return key, ok
	}
	select {
	case <-wait:
	case <-ctx.Done():
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.cached(kid)
}

// lookup answers from a fresh cache, or returns the channel of the refresh to
// wait for, starting one when it is due.
func (c *JWKSClient) lookup(
	ctx context.Context, kid string,
) (key VerificationKey, ok bool, wait <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	key, ok = c.keys[kid]
	if ok && now.Sub(c.fetchedAt) < c.ttl && !c.tooStale(now) {
		return key, true, nil
	}
	if c.inflight == nil && now.Sub(c.fetchedAt) >= c.minRefresh {
		// The attempt time is recorded up front so failures are rate-limited too.
		c.fetchedAt = now
		c.inflight = make(chan struct{})
		go c.refresh(context.WithoutCancel(ctx), c.inflight)
	}
	if c.inflight != nil {
		return VerificationKey{}, false, c.inflight
	}
	key, ok = c.cached(kid)

	return key, ok, nil
}

// cached returns kid from the cache unless the cache is too stale. c.mu must be
// held.
func (c *JWKSClient) cached(kid string) (VerificationKey, bool) {
	key, ok := c.keys[kid]
	if ok && c.tooStale(c.now()) {
		return VerificationKey{}, false
	}

	return key, ok
}

// tooStale reports whether refreshes are failing and the last successful fetch
// is older than MaxStale. A cache that was never refreshed unsuccessfully is
// never too stale: it is either fresh or about to be refreshed.
func (c *JWKSClient) tooStale(now time.Time) bool {
	return c.failing && c.maxStale > 0 && now.Sub(c.lastOK) > c.maxStale
}

// refresh fetches the set and replaces the cache, then closes done; on failure
// the previous set stays. It records the time of the last success so a long
// outage can fail closed.
func (c *JWKSClient) refresh(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, jwksRefreshTimeout)
	defer cancel()
	keys, err := c.fetch(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(done)
	c.inflight = nil
	if err != nil {
		c.failing = true
		return
	}
	c.keys = keys
	c.lastOK = c.fetchedAt
	c.failing = false
}

// fetch downloads and parses the JWKS.
func (c *JWKSClient) fetch(ctx context.Context) (StaticVerificationKeys, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("jwt: build jwks request: %w", err)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwt: fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwt: fetch jwks: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, fmt.Errorf("jwt: read jwks: %w", err)
	}

	parsed, err := ParseVerificationKeys(body)
	if err != nil {
		return nil, err
	}

	return NewStaticVerificationKeys(parsed...), nil
}
