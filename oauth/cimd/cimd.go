// Package cimd resolves and caches OAuth Client ID Metadata Documents
// (CIMD) over HTTPS with SSRF protections.
package cimd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"go.ralva.dev/identity/v3/oauth"
)

const (
	defaultCIMDTimeout  = 5 * time.Second
	defaultCIMDCacheTTL = 5 * time.Minute
	maxCIMDBodyBytes    = 64 << 10
	maxCIMDRedirects    = 3
	teredoServerByte    = 4
	teredoClientByte    = 12
	teredoClientMask    = 0xff
)

var (
	errBlockedCIMDHost = errors.New("cimd: host resolves to a non-public address")

	teredoPrefix         = netip.MustParsePrefix("2001::/32")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	nat64Prefix          = netip.MustParsePrefix("64:ff9b::/96")
	ipv4CompatiblePrefix = netip.MustParsePrefix("::/96")

	forbiddenV4Prefixes = mustParsePrefixes(
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
	)

	forbiddenV6Prefixes = mustParsePrefixes(
		"64:ff9b:1::/48",
		"100::/64",
		"2001::/32",
		"2001:db8::/32",
		"3fff::/20",
		"fec0::/10",
	)
)

// cimdDocument is the subset of draft-ietf-oauth-client-id-metadata-document
// needed to authorize a public PKCE MCP client.
type cimdDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
	RedirectURIs            []string `json:"redirect_uris"`
}

type cachedCIMD struct {
	expires time.Time
	client  oauth.Client
}

// Config configures Fetcher.
type Config struct {
	HTTPClient *http.Client
	Now        func() time.Time
	CacheTTL   time.Duration
}

// Fetcher resolves and caches Client ID Metadata Documents over HTTPS with
// SSRF protections against private, loopback, link-local, and metadata IPs.
type Fetcher struct {
	client *http.Client
	now    func() time.Time
	cache  map[string]cachedCIMD
	ttl    time.Duration
	mu     sync.Mutex
}

// New constructs a Fetcher. A nil HTTPClient builds an SSRF-hardened client
// that refuses non-public IPs and cross-origin private redirects.
func New(cfg Config) *Fetcher {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = defaultCIMDCacheTTL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = safeCIMDHTTPClient()
	}

	return &Fetcher{
		client: client,
		now:    now,
		cache:  make(map[string]cachedCIMD),
		ttl:    ttl,
	}
}

// Fetch resolves clientID as a CIMD document, returning a public PKCE client.
func (f *Fetcher) Fetch(ctx context.Context, clientID string) (oauth.Client, error) {
	if !oauth.IsCIMDClientID(clientID) {
		err := oauth.InvalidClientError("client_id is not a valid HTTPS metadata document URL")
		return oauth.Client{}, fmt.Errorf("cimd: %w", err)
	}

	f.mu.Lock()
	if hit, ok := f.cache[clientID]; ok && f.now().Before(hit.expires) {
		f.mu.Unlock()

		return hit.client, nil
	}
	f.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, http.NoBody)
	if err != nil {
		return oauth.Client{}, fmt.Errorf("cimd: %w", oauth.InvalidClientError("invalid metadata URL"))
	}
	req.Header.Set("Accept", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		err := oauth.InvalidClientError("unable to fetch client metadata document")
		return oauth.Client{}, fmt.Errorf("cimd: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("client metadata returned HTTP %d", resp.StatusCode)
		return oauth.Client{}, fmt.Errorf("cimd: %w", oauth.InvalidClientError(msg))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCIMDBodyBytes+1))
	if err != nil || len(body) > maxCIMDBodyBytes {
		err := oauth.InvalidClientError("client metadata document unreadable or too large")
		return oauth.Client{}, fmt.Errorf("cimd: %w", err)
	}

	var doc cimdDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return oauth.Client{}, fmt.Errorf(
			"cimd: %w",
			oauth.InvalidClientError("client metadata document is not valid JSON"),
		)
	}
	if doc.ClientID != clientID {
		return oauth.Client{}, fmt.Errorf(
			"cimd: %w",
			oauth.InvalidClientError("client_id mismatch in metadata document"),
		)
	}
	if doc.TokenEndpointAuthMethod != "" && doc.TokenEndpointAuthMethod != oauth.AuthMethodNone {
		return oauth.Client{}, fmt.Errorf(
			"cimd: %w",
			oauth.InvalidClientError("CIMD clients must use token_endpoint_auth_method=none"),
		)
	}
	if len(doc.RedirectURIs) == 0 {
		return oauth.Client{}, fmt.Errorf(
			"cimd: %w",
			oauth.InvalidClientError("client metadata document declares no redirect_uris"),
		)
	}

	name := strings.TrimSpace(doc.ClientName)
	if name == "" {
		name = clientID
	}
	var allowedScopes []string
	if doc.Scope != "" {
		allowedScopes = strings.Fields(doc.Scope)
	}

	resolved := oauth.Client{
		ID:            clientID,
		Name:          name,
		RedirectURIs:  doc.RedirectURIs,
		AllowedScopes: allowedScopes,
		IsCIMD:        true,
	}

	f.mu.Lock()
	f.cache[clientID] = cachedCIMD{client: resolved, expires: f.now().Add(f.ttl)}
	f.mu.Unlock()

	return resolved, nil
}

func safeCIMDHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: defaultCIMDTimeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("cimd: split host port: %w", err)
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("cimd: resolve cimd host: %w", err)
			}
			for _, ip := range ips {
				if !isPublicAddr(ip) {
					return nil, errBlockedCIMDHost
				}
			}
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				err = dialErr
			}
			if err == nil {
				return nil, errBlockedCIMDHost
			}

			return nil, err
		},
	}

	return &http.Client{
		Timeout:   defaultCIMDTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxCIMDRedirects {
				return errors.New("cimd: too many redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("cimd: cimd redirect must stay on https")
			}

			return nil
		},
	}
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	if addr.Is4() {
		return !inPrefixes(addr, forbiddenV4Prefixes)
	}
	if inPrefixes(addr, forbiddenV6Prefixes) {
		return false
	}
	for _, embedded := range embeddedIPv4(addr) {
		if !isPublicAddr(embedded) {
			return false
		}
	}

	return true
}

func inPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool {
		return p.Contains(addr)
	})
}

func embeddedIPv4(addr netip.Addr) []netip.Addr {
	bytes := addr.As16()
	at := func(i int, xor byte) netip.Addr {
		return netip.AddrFrom4([4]byte{bytes[i] ^ xor, bytes[i+1] ^ xor, bytes[i+2] ^ xor, bytes[i+3] ^ xor})
	}
	switch {
	case teredoPrefix.Contains(addr):
		return []netip.Addr{at(teredoServerByte, 0), at(teredoClientByte, teredoClientMask)}
	case sixToFourPrefix.Contains(addr):
		return []netip.Addr{at(2, 0)}
	case nat64Prefix.Contains(addr), ipv4CompatiblePrefix.Contains(addr):
		return []netip.Addr{at(teredoClientByte, 0)}
	default:
		return nil
	}
}

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(cidrs))
	for i, cidr := range cidrs {
		out[i] = netip.MustParsePrefix(cidr)
	}

	return out
}
