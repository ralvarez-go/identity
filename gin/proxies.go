package gin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"github.com/gin-gonic/gin"
)

const (
	// probeRemote and probeClaimed are documentation addresses (RFC 5737): no
	// real proxy list contains the first, and the second is what a spoofing
	// client would claim.
	probeRemote  = "203.0.113.9:40000"
	probeClaimed = "198.51.100.7"
)

// ErrTrustedProxies is returned, wrapped, by TrustProxies and
// CheckTrustedProxies for a proxy configuration that lets a client choose the
// address identity records.
var ErrTrustedProxies = errors.New("identitygin: unsafe trusted proxies")

// TrustProxies sets the proxies whose X-Forwarded-For and X-Real-IP headers the
// engine believes, and nothing else. Call it once at startup with the
// addresses or CIDRs of the reverse proxies that really sit in front of the
// application. With no argument no proxy is trusted, which is right when the
// application is reached directly: ClientIP is then the connection's address,
// which a client cannot forge.
//
// It refuses an entry that is not an address or CIDR, and one that covers
// every address (a /0, gin's own default), which would let any client choose
// its IP. The list is yours to keep: proxy ranges change (Cloudflare and the
// cloud load balancers publish theirs), so identitygin ships none.
func TrustProxies(engine *gin.Engine, proxies ...string) error {
	for _, p := range proxies {
		prefix, err := parseProxy(p)
		if err != nil {
			return fmt.Errorf("%w: %q: %w", ErrTrustedProxies, p, err)
		}
		if prefix.Bits() == 0 {
			return fmt.Errorf("%w: %q trusts every address", ErrTrustedProxies, p)
		}
	}
	if proxies == nil {
		proxies = []string{}
	}
	if err := engine.SetTrustedProxies(proxies); err != nil {
		return fmt.Errorf("%w: %w", ErrTrustedProxies, err)
	}

	return nil
}

// parseProxy reads an address or a CIDR.
func parseProxy(s string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(s); err == nil {
		return prefix, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an address or CIDR: %w", err)
	}

	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// CheckTrustedProxies probes the engine the way a spoofing client would: a
// request from an unrelated address that claims another in X-Forwarded-For. It
// returns ErrTrustedProxies when ClientIP believes the claim, which is gin's
// default (it trusts every proxy) until SetTrustedProxies or TrustProxies runs.
// Call it after configuring the engine and before serving, and fail startup on
// the error. It cannot see whether the proxies you listed are the right ones,
// and a TrustedPlatform header (Cloudflare, say) is trusted from anyone by
// design, so it is safe only if the application is unreachable except through
// that platform.
func CheckTrustedProxies(engine *gin.Engine) error {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.RemoteAddr = probeRemote
	req.Header.Set("X-Forwarded-For", probeClaimed)
	req.Header.Set("X-Real-IP", probeClaimed)
	c := gin.CreateTestContextOnly(httptest.NewRecorder(), engine)
	c.Request = req

	if got := c.ClientIP(); got != host(probeRemote) {
		return fmt.Errorf(
			"%w: a client at %s that sent X-Forwarded-For %s was recorded as %s; call TrustProxies",
			ErrTrustedProxies, host(probeRemote), probeClaimed, got,
		)
	}

	return nil
}

func host(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}

	return h
}
