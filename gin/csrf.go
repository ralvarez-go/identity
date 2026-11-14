package gin

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	headerOrigin       = "Origin"
	headerSecFetchSite = "Sec-Fetch-Site"
	secFetchSameOrigin = "same-origin"
	secFetchNone       = "none"
	wildcardOrigin     = "*"

	msgCrossOrigin = "cross-origin request rejected"
)

// ErrSameOriginConfig is returned, wrapped, by RequireSameOrigin for a
// malformed allowed origin. It is a startup error.
var ErrSameOriginConfig = errors.New("identitygin: invalid same-origin config")

// SameOriginConfig configures RequireSameOrigin.
type SameOriginConfig struct {
	// AllowedOrigins are the origins, each a scheme, host and optional port
	// with no path ("https://app.example.com"), whose pages may make unsafe
	// requests even when the browser reports them cross-site or sends no
	// Sec-Fetch-Site header. Empty means only same-origin requests pass. "*"
	// is refused.
	//
	// A default port (":443" for https, ":80" for http) is dropped from both
	// sides of the comparison, since browsers never send it. List only origins
	// you control: a listed origin may make unsafe requests, so a subdomain
	// takeover on one of them defeats the guard.
	AllowedOrigins []string
}

// RequireSameOrigin returns a CSRF guard for cookie-authenticated routes. It
// lets safe methods (GET, HEAD, OPTIONS, TRACE) through and, for any other
// method, requires that the browser vouches for the request:
//
//   - Sec-Fetch-Site of "same-origin", or "none" (a user-initiated request),
//     passes; any other value ("same-site", "cross-site") passes only with an
//     Origin header listed in SameOriginConfig.AllowedOrigins;
//   - without Sec-Fetch-Site, an Origin header listed in AllowedOrigins passes;
//   - a request with neither header is rejected, because a browser that sends
//     neither cannot be told from a forged request;
//   - a request that RequireAuth actually authenticated from its
//     "Authorization: Bearer" header (a PAT, or a session JWT accepted under
//     WithBearerSession) passes untouched, since a browser never attaches that
//     header by itself, so it is not forgeable and non-browser API clients
//     keep working. The mere presence of a Bearer header is NOT enough: a
//     request RequireAuth has not authenticated (AuthMethod is MethodNone)
//     gets no exemption, so a dummy header cannot switch the guard off.
//
// Rejection is a 403, see WithForbidden and WithProblem. Mount it after
// RequireAuth (or at least after anything that answers a missing credential
// with 401) so an unauthenticated non-browser request gets the 401 it
// deserves rather than a 403. Only WithForbidden and WithProblem apply.
//
// IMPORTANT: mount RequireSameOrigin AFTER RequireAuth on routes that accept a
// Bearer credential; before it, the bearer exemption never applies. Routes
// that are cookie-authenticated without RequireAuth (refresh, logout) are
// protected in full, a Bearer header does not exempt them. The exemption
// relies on browsers not attaching Authorization by themselves, so a CORS
// policy must not allow the Authorization header from untrusted origins.
func RequireSameOrigin(cfg SameOriginConfig, opts ...Option) (gin.HandlerFunc, error) {
	allowed := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, raw := range cfg.AllowedOrigins {
		origin, err := normalizeOrigin(raw)
		if err != nil {
			return nil, err
		}
		if origin != "" {
			allowed[origin] = struct{}{}
		}
	}
	rc := newConfig(opts)

	return func(c *gin.Context) {
		if isSafeMethod(c.Request.Method) || sameOriginRequest(c, allowed) {
			c.Next()

			return
		}
		rc.deny(c, rc.forbidden, http.StatusForbidden, msgCrossOrigin)
	}, nil
}

func isSafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

// sameOriginRequest reports whether an unsafe request may proceed.
func sameOriginRequest(c *gin.Context, allowed map[string]struct{}) bool {
	if authenticatedByBearer(c) {
		return true
	}
	site := strings.ToLower(c.GetHeader(headerSecFetchSite))
	if site == secFetchSameOrigin || site == secFetchNone {
		return true
	}
	origin := canonicalOrigin(strings.TrimRight(c.GetHeader(headerOrigin), "/"))
	if origin == "" {
		return false
	}
	_, ok := allowed[origin]

	return ok
}

// normalizeOrigin trims, lowercases and validates one allowed origin. A blank
// entry yields "".
func normalizeOrigin(raw string) (string, error) {
	origin := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if origin == "" {
		return "", nil
	}
	if origin == wildcardOrigin {
		return "", fmt.Errorf("%w: %q is not allowed", ErrSameOriginConfig, wildcardOrigin)
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%w: %q is not a bare http(s) origin", ErrSameOriginConfig, raw)
	}

	return canonicalOrigin(origin), nil
}

// canonicalOrigin lowercases an origin and drops its scheme's default port, so
// "https://app.example.com:443" and "https://app.example.com" compare equal. A
// value that does not parse is returned lowercased, and matches nothing real.
func canonicalOrigin(raw string) string {
	origin := strings.ToLower(raw)
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return origin
	}
	if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		host := u.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		u.Host = host
	}

	return u.Scheme + "://" + u.Host
}

// SameOriginGroup returns a child group of parent with RequireSameOrigin
// mounted on it, for the cookie-authenticated routes that run without
// RequireAuth (refresh, logout): there the guard is the only CSRF defense.
//
//	auth, err := gin.SameOriginGroup(api, "/auth", cfg)
//	auth.POST("/refresh", refresh)
//	auth.POST("/logout", logout)
func SameOriginGroup(
	parent *gin.RouterGroup,
	relativePath string,
	cfg SameOriginConfig,
	opts ...Option,
) (*gin.RouterGroup, error) {
	guard, err := RequireSameOrigin(cfg, opts...)
	if err != nil {
		return nil, err
	}

	return parent.Group(relativePath, guard), nil
}
