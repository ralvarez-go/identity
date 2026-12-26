package gin

import (
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	// TrustedDeviceCookieName is the host-only cookie that remembers a device
	// for the second factor. __Host- requires Secure, Path=/ and no Domain;
	// an insecure or domain-scoped configuration falls back to
	// TrustedDeviceCookieFallback.
	TrustedDeviceCookieName = "__Host-trusted_device"
	// TrustedDeviceCookieFallback is the name used when __Host- cannot apply.
	TrustedDeviceCookieFallback = "trusted_device"
)

// trustedDeviceName picks the cookie name the configuration can use.
func (k Cookies) trustedDeviceName() string {
	if k.Insecure || k.Domain != "" {
		return TrustedDeviceCookieFallback
	}

	return TrustedDeviceCookieName
}

// SetTrustedDevice writes the raw token a TrustDevice call returned, HttpOnly,
// SameSite=Lax and Secure (unless Insecure). ttl is the server-side lifetime;
// the cookie carries the same max age.
func (k Cookies) SetTrustedDevice(c *gin.Context, token string, ttl time.Duration) {
	k.warnInsecure(c)
	//nolint:gosec // Secure defaults true via k.Secured(); opt-out only for local HTTP dev
	http.SetCookie(c.Writer, &http.Cookie{
		Name:        k.trustedDeviceName(),
		Value:       url.QueryEscape(token),
		MaxAge:      int(ttl.Seconds()),
		Path:        "/",
		Domain:      k.Domain,
		Secure:      k.Secured(),
		HttpOnly:    true,
		SameSite:    http.SameSiteLaxMode,
		Partitioned: k.Partitioned,
	})
}

// ClearTrustedDevice expires the cookie, so the next 2FA asks for a code.
func (k Cookies) ClearTrustedDevice(c *gin.Context) {
	//nolint:gosec // Secure defaults true via k.Secured(); opt-out only for local HTTP dev
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     k.trustedDeviceName(),
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		Domain:   k.Domain,
		Secure:   k.Secured(),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// TrustedDeviceToken returns the raw token of the request's cookie, or "".
func TrustedDeviceToken(c *gin.Context) string {
	for _, name := range []string{TrustedDeviceCookieName, TrustedDeviceCookieFallback} {
		if v, err := c.Cookie(name); err == nil && v != "" {
			return v
		}
	}

	return ""
}
