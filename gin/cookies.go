package gin

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// AccessCookieName is the cookie that carries the access token.
	AccessCookieName = "access_token"
	// RefreshCookieName is the cookie that carries the refresh token.
	RefreshCookieName = "refresh_token"
	// SecurePrefix is the cookie-name prefix browsers enforce as "Secure": a
	// plain-HTTP origin or sibling cannot set such a cookie. Unlike HostPrefix
	// it has no Path or Domain rule, so the refresh cookie can take it.
	SecurePrefix = "__Secure-"

	// AccessCookiePath scopes the access cookie to the whole app.
	AccessCookiePath = "/"
	// DefaultRefreshCookiePath scopes the refresh cookie to the auth endpoints
	// only, so it is never sent on ordinary API requests. Override it through
	// Cookies.RefreshPath when the auth routes live elsewhere.
	DefaultRefreshCookiePath = "/api/auth"

	// HostPrefix is the cookie-name prefix browsers enforce as "Secure, no
	// Domain, Path=/".
	HostPrefix = "__Host-"
)

// ErrCookiesConfig is returned, wrapped, by Cookies.Validate for a
// combination of settings browsers would reject or silently downgrade.
var ErrCookiesConfig = errors.New("identitygin: invalid cookies config")

// Cookies writes and clears the access/refresh token cookies. Both are
// HttpOnly and SameSite=Strict. The zero value is usable for clearing; set the
// TTLs to write.
type Cookies struct {
	// Logger receives the insecure-cookie warning; nil means slog.Default().
	Logger *slog.Logger
	// Domain is the cookie Domain attribute; empty means the request host.
	Domain string
	// RefreshPath is the refresh cookie's Path; empty means
	// DefaultRefreshCookiePath.
	RefreshPath string
	// AccessTTL and RefreshTTL are the cookie lifetimes in seconds, normally
	// the tokens' own TTLs.
	AccessTTL  int
	RefreshTTL int
	// Secure marks the cookies Secure (HTTPS only). It is the default whether
	// or not it is set: only Insecure turns it off, so a deployment that forgets
	// it does not send tokens over plain HTTP. Kept for configs that already set
	// it.
	Secure bool
	// Insecure is the explicit opt-out of Secure, for local development over
	// plain HTTP. It cannot be combined with Secure, Partitioned or HostPrefix.
	// Set warns when it is on for a request that arrived over TLS.
	Insecure bool
	// Partitioned adds the Partitioned attribute (CHIPS) to both cookies, for
	// embedded, cross-site use. It requires Secure.
	Partitioned bool
	// HostPrefix names the access cookie "__Host-access_token" (see
	// AccessName), so a browser refuses it unless it is Secure, has no Domain
	// and Path=/. It requires Secure and an empty Domain. The refresh cookie
	// cannot take the __Host- prefix: it needs Path=/ while the refresh cookie
	// is scoped to RefreshPath (/api/auth by default), so it keeps its name
	// and path.
	HostPrefix bool
	// RefreshPrefix names the refresh cookie "__Secure-refresh_token" (see
	// RefreshName). Read it back with Cookies.RefreshToken; the package-level
	// RefreshToken reads the unprefixed name. Turning it on signs everyone out
	// once, because the old cookie has another name; Clear expires both.
	RefreshPrefix bool
}

// AccessName is the name of the access cookie: AccessCookieName, or
// "__Host-" + AccessCookieName under HostPrefix. Pass it to
// WithAccessCookieName so RequireAuth reads the same cookie Set writes.
func (k Cookies) AccessName() string {
	if k.HostPrefix {
		return HostPrefix + AccessCookieName
	}

	return AccessCookieName
}

// RefreshName is the name of the refresh cookie: RefreshCookieName, or
// "__Secure-" + RefreshCookieName under RefreshPrefix.
func (k Cookies) RefreshName() string {
	if k.RefreshPrefix {
		return SecurePrefix + RefreshCookieName
	}

	return RefreshCookieName
}

// RefreshToken returns the raw refresh token from the cookie named by
// RefreshName, or "" when there is none.
func (k Cookies) RefreshToken(c *gin.Context) string {
	raw, err := c.Cookie(k.RefreshName())
	if err != nil {
		return ""
	}

	return raw
}

// Secured reports whether the cookies are written Secure: always, unless
// Insecure opts out.
func (k Cookies) Secured() bool {
	return !k.Insecure
}

// Validate reports a settings combination browsers would reject: Secure with
// Insecure, Partitioned or HostPrefix with Insecure, or HostPrefix with a
// Domain. Call it once at startup.
func (k Cookies) Validate() error {
	var problems []string
	if k.Secure && k.Insecure {
		problems = append(problems, "Secure and Insecure contradict each other")
	}
	if k.Partitioned && k.Insecure {
		problems = append(problems, "Partitioned requires Secure")
	}
	if k.HostPrefix && k.Insecure {
		problems = append(problems, "HostPrefix requires Secure")
	}
	if k.RefreshPrefix && k.Insecure {
		problems = append(problems, "RefreshPrefix requires Secure")
	}
	if k.HostPrefix && k.Domain != "" {
		problems = append(problems, "HostPrefix requires an empty Domain")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrCookiesConfig, strings.Join(problems, "; "))
	}
	if k.Domain != "" && !k.HostPrefix {
		k.logger().Warn("identitygin: cookies scoped to a Domain are sent to, and can be overwritten by, " +
			"every sibling subdomain; prefer host-only cookies with HostPrefix")
	}

	return nil
}

// write sets one HttpOnly, SameSite=Strict cookie, adding Partitioned, which
// gin's SetCookie cannot express.
func (k Cookies) write(c *gin.Context, name, value string, maxAge int, path string) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:        name,
		Value:       url.QueryEscape(value),
		MaxAge:      maxAge,
		Path:        path,
		Domain:      k.Domain,
		Secure:      k.Secured(),
		HttpOnly:    true,
		SameSite:    http.SameSiteStrictMode,
		Partitioned: k.Partitioned,
	})
}

// warnInsecure logs when cookies are written without Secure on a connection
// that is TLS. The scheme is read from the connection, never from a
// client-sent X-Forwarded-Proto, which anyone can set.
func (k Cookies) warnInsecure(c *gin.Context) {
	if k.Secured() || c.Request.TLS == nil {
		return
	}
	k.logger().WarnContext(c.Request.Context(), "identitygin: auth cookies written without Secure on an HTTPS request")
}

func (k Cookies) logger() *slog.Logger {
	if k.Logger == nil {
		return slog.Default()
	}

	return k.Logger
}

// Set writes both token cookies from a freshly issued pair.
func (k Cookies) Set(c *gin.Context, pair identityauth.TokenPair) {
	k.warnInsecure(c)
	k.write(c, k.AccessName(), pair.Access, k.AccessTTL, AccessCookiePath)
	k.write(c, k.RefreshName(), pair.Refresh, k.RefreshTTL, k.refreshPath())
}

// Clear expires both token cookies. Call it after any operation that ends the
// caller's session as a side effect (logout, password change, ...), or the
// browser keeps sending a token identity has already revoked.
func (k Cookies) Clear(c *gin.Context) {
	k.write(c, k.AccessName(), "", -1, AccessCookiePath)
	k.write(c, k.RefreshName(), "", -1, k.refreshPath())
	if k.RefreshPrefix {
		k.write(c, RefreshCookieName, "", -1, k.refreshPath()) // the name used before the prefix
	}
}

func (k Cookies) refreshPath() string {
	if k.RefreshPath == "" {
		return DefaultRefreshCookiePath
	}
	return k.RefreshPath
}

// RefreshToken returns the raw refresh token from the request's cookie, or ""
// when there is none.
func RefreshToken(c *gin.Context) string {
	raw, err := c.Cookie(RefreshCookieName)
	if err != nil {
		return ""
	}
	return raw
}

// SetAccess writes only the access cookie, valid for maxAge seconds, and leaves
// the refresh cookie alone. An impersonation uses it: the administrator's own
// refresh cookie stays, so leaving the impersonation (ClearAccess) lets the next
// refresh bring the administrator's session back.
func (k Cookies) SetAccess(c *gin.Context, token string, maxAge int) {
	k.warnInsecure(c)
	k.write(c, k.AccessName(), token, maxAge, AccessCookiePath)
}

// ClearAccess expires only the access cookie.
func (k Cookies) ClearAccess(c *gin.Context) {
	k.write(c, k.AccessName(), "", -1, AccessCookiePath)
}
