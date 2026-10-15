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
}

// JWKSClient is a KeySource that fetches and caches an issuer's JWKS. A token
// with an unknown kid triggers one rate-limited refresh, which is how a key
// rotation reaches a verifier without a restart.
type JWKSClient struct {
	fetchedAt  time.Time
	keys       map[string]ed25519.PublicKey
	client     *http.Client
	url        string
	ttl        time.Duration
	minRefresh time.Duration
	mu         sync.Mutex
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

	return &JWKSClient{client: client, url: cfg.URL, ttl: ttl, minRefresh: minRefresh}, nil
}

// Key returns the public key for kid, refreshing the cached set when it is
// stale or does not contain kid (subject to MinRefresh). A fetch failure with a
// cached set falls back to the cache, so a brief issuer outage does not log
// everyone out.
func (c *JWKSClient) Key(ctx context.Context, kid string) (ed25519.PublicKey, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	key, ok := c.keys[kid]
	fresh := time.Since(c.fetchedAt) < c.ttl
	if ok && fresh {
		return key, true
	}
	if time.Since(c.fetchedAt) >= c.minRefresh {
		c.refresh(ctx)
		key, ok = c.keys[kid]
	}

	return key, ok
}

// refresh replaces the cached set; on failure the previous set stays. It
// records the attempt time either way so failures are rate-limited too.
func (c *JWKSClient) refresh(ctx context.Context) {
	c.fetchedAt = time.Now()

	keys, err := c.fetch(ctx)
	if err != nil {
		return
	}
	c.keys = keys
}

// fetch downloads and parses the JWKS.
func (c *JWKSClient) fetch(ctx context.Context) (map[string]ed25519.PublicKey, error) {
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

	parsed, err := ParseJWKS(body)
	if err != nil {
		return nil, err
	}

	keys := make(map[string]ed25519.PublicKey, len(parsed))
	for _, key := range parsed {
		keys[key.KID] = key.Key
	}

	return keys, nil
}
