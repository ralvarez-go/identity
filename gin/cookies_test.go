package gin_test

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

// cookiesFrom runs fn against a fresh context and returns the Set-Cookie
// cookies it produced, keyed by name.
func cookiesFrom(t *testing.T, fn func(*gin.Context)) map[string]*http.Cookie {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	fn(c)

	out := map[string]*http.Cookie{}
	for _, ck := range w.Result().Cookies() {
		out[ck.Name] = ck
	}
	return out
}

func TestCookies_Set(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{Domain: "example.com", AccessTTL: 900, RefreshTTL: 604800, Secure: true}

	got := cookiesFrom(t, func(c *gin.Context) {
		k.Set(c, identityauth.TokenPair{Access: "A", Refresh: "R"})
	})

	access, refresh := got[identitygin.AccessCookieName], got[identitygin.RefreshCookieName]
	if access == nil || refresh == nil {
		t.Fatalf("cookies = %v, want both access and refresh", got)
	}
	for _, tt := range []struct {
		ck          *http.Cookie
		value, path string
		maxAge      int
	}{
		{access, "A", "/", 900},
		{refresh, "R", "/api/auth", 604800},
	} {
		if tt.ck.Value != tt.value || tt.ck.Path != tt.path || tt.ck.MaxAge != tt.maxAge {
			t.Errorf("%s = value %q path %q maxAge %d, want %q %q %d",
				tt.ck.Name, tt.ck.Value, tt.ck.Path, tt.ck.MaxAge, tt.value, tt.path, tt.maxAge)
		}
		if !tt.ck.HttpOnly || !tt.ck.Secure || tt.ck.SameSite != http.SameSiteStrictMode ||
			tt.ck.Domain != "example.com" {
			t.Errorf(
				"%s flags = httpOnly %v secure %v sameSite %v domain %q, want HttpOnly, Secure, Strict, example.com",
				tt.ck.Name,
				tt.ck.HttpOnly,
				tt.ck.Secure,
				tt.ck.SameSite,
				tt.ck.Domain,
			)
		}
	}
}

func TestCookies_Set_CustomRefreshPathAndInsecure(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{RefreshPath: "/v1/auth", AccessTTL: 1, RefreshTTL: 2, Insecure: true}

	got := cookiesFrom(t, func(c *gin.Context) { k.Set(c, identityauth.TokenPair{Access: "A", Refresh: "R"}) })

	if p := got[identitygin.RefreshCookieName].Path; p != "/v1/auth" {
		t.Errorf("refresh path = %q, want /v1/auth", p)
	}
	if got[identitygin.AccessCookieName].Secure {
		t.Error("Insecure must turn Secure off (local HTTP development)")
	}
}

func TestCookies_Clear_ExpiresBoth(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{Domain: "example.com", Secure: true}

	got := cookiesFrom(t, k.Clear)

	for _, name := range []string{identitygin.AccessCookieName, identitygin.RefreshCookieName} {
		ck := got[name]
		if ck == nil {
			t.Fatalf("no Set-Cookie for %s", name)
		}
		if ck.Value != "" || ck.MaxAge >= 0 {
			t.Errorf("%s = value %q maxAge %d, want an expired empty cookie", name, ck.Value, ck.MaxAge)
		}
	}
	// A cookie only clears if Path (and Domain) match the one it replaces.
	if got[identitygin.RefreshCookieName].Path != "/api/auth" || got[identitygin.AccessCookieName].Path != "/" {
		t.Errorf("clear paths = %q / %q, want them to match Set",
			got[identitygin.AccessCookieName].Path, got[identitygin.RefreshCookieName].Path)
	}
}

func TestRefreshToken(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if got := identitygin.RefreshToken(c); got != "" {
		t.Errorf("RefreshToken without a cookie = %q, want empty", got)
	}

	c.Request.AddCookie(&http.Cookie{Name: identitygin.RefreshCookieName, Value: "R"})
	if got := identitygin.RefreshToken(c); got != "R" {
		t.Errorf("RefreshToken = %q, want R", got)
	}
}

func TestCookies_PartitionedAndHostPrefix(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{Secure: true, Partitioned: true, HostPrefix: true, AccessTTL: 60, RefreshTTL: 120}
	if err := k.Validate(); err != nil {
		t.Fatal(err)
	}
	got := cookiesFrom(t, func(c *gin.Context) { k.Set(c, identityauth.TokenPair{Access: "a.b", Refresh: "r"}) })
	access, refresh := got["__Host-access_token"], got["refresh_token"]
	if access == nil || refresh == nil {
		t.Fatalf("cookies = %v, want __Host-access_token and refresh_token", got)
	}
	if !access.Partitioned || !refresh.Partitioned || access.Path != "/" || access.Domain != "" || !access.Secure {
		t.Errorf("access = %+v", access)
	}
	if refresh.Path != identitygin.DefaultRefreshCookiePath || access.Value != "a.b" {
		t.Errorf("refresh path = %q access value = %q", refresh.Path, access.Value)
	}
	if k.AccessName() != "__Host-access_token" || (identitygin.Cookies{}).AccessName() != "access_token" {
		t.Error("AccessName mismatch")
	}

	cleared := cookiesFrom(t, func(c *gin.Context) { k.Clear(c) })
	if cleared["__Host-access_token"] == nil || cleared["__Host-access_token"].MaxAge != -1 {
		t.Errorf("clear = %v", cleared)
	}
}

func TestCookies_Validate(t *testing.T) {
	t.Parallel()
	for _, k := range []identitygin.Cookies{
		{Partitioned: true, Insecure: true},
		{HostPrefix: true, Insecure: true},
		{HostPrefix: true, Secure: true, Domain: "example.com"},
		{Secure: true, Insecure: true},
	} {
		if err := k.Validate(); !errors.Is(err, identitygin.ErrCookiesConfig) {
			t.Errorf("%+v: err = %v", k, err)
		}
	}
	if err := (identitygin.Cookies{}).Validate(); err != nil {
		t.Errorf("zero value: %v", err)
	}
}

func TestCookies_SecureIsTheDefault(t *testing.T) {
	t.Parallel()
	for _, k := range []identitygin.Cookies{{}, {Secure: true}} {
		got := cookiesFrom(t, func(c *gin.Context) { k.Set(c, identityauth.TokenPair{Access: "A", Refresh: "R"}) })
		if !got[identitygin.AccessCookieName].Secure || !got[identitygin.RefreshCookieName].Secure || !k.Secured() {
			t.Errorf("%+v: cookies are not Secure by default", k)
		}
	}
}

func TestCookies_WarnsInsecureOverTLSOnly(t *testing.T) {
	t.Parallel()
	var buf strings.Builder
	k := identitygin.Cookies{Insecure: true, Logger: slog.New(slog.NewTextHandler(&buf, nil))}
	cookiesFrom(t, func(c *gin.Context) {
		c.Request.TLS = &tls.ConnectionState{}
		k.Set(c, identityauth.TokenPair{})
	})
	if !strings.Contains(buf.String(), "without Secure") {
		t.Errorf("log = %q, want insecure warning", buf.String())
	}
	buf.Reset()
	cookiesFrom(t, func(c *gin.Context) { k.Set(c, identityauth.TokenPair{}) })
	if buf.Len() != 0 {
		t.Errorf("plain HTTP must not warn: %q", buf.String())
	}
	// A client-sent header decides nothing.
	cookiesFrom(t, func(c *gin.Context) {
		c.Request.Header.Set("X-Forwarded-Proto", "https")
		k.Set(c, identityauth.TokenPair{})
	})
	if buf.Len() != 0 {
		t.Errorf("X-Forwarded-Proto must not warn: %q", buf.String())
	}
}

func TestCookies_RefreshPrefix(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{RefreshPrefix: true, AccessTTL: 60, RefreshTTL: 120}
	if k.RefreshName() != "__Secure-refresh_token" || (identitygin.Cookies{}).RefreshName() != "refresh_token" {
		t.Fatal("RefreshName mismatch")
	}
	got := cookiesFrom(t, func(c *gin.Context) { k.Set(c, identityauth.TokenPair{Access: "A", Refresh: "R"}) })
	refresh := got["__Secure-refresh_token"]
	if refresh == nil || !refresh.Secure || refresh.Path != identitygin.DefaultRefreshCookiePath ||
		got["refresh_token"] != nil {
		t.Errorf("cookies = %v", got)
	}

	// Clear expires the prefixed cookie and the name used before the prefix.
	cleared := cookiesFrom(t, func(c *gin.Context) { k.Clear(c) })
	if cleared["__Secure-refresh_token"] == nil || cleared["refresh_token"] == nil {
		t.Errorf("clear = %v", cleared)
	}

	// The method reads the prefixed name only; the package function the plain one.
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	c.Request.AddCookie(&http.Cookie{Name: "refresh_token", Value: "plain"})
	if k.RefreshToken(c) != "" || identitygin.RefreshToken(c) != "plain" {
		t.Errorf("method = %q, func = %q", k.RefreshToken(c), identitygin.RefreshToken(c))
	}
	c.Request.AddCookie(&http.Cookie{Name: "__Secure-refresh_token", Value: "R"})
	if k.RefreshToken(c) != "R" {
		t.Errorf("method = %q, want R", k.RefreshToken(c))
	}

	if err := (identitygin.Cookies{RefreshPrefix: true, Insecure: true}).Validate(); !errors.Is(
		err,
		identitygin.ErrCookiesConfig,
	) {
		t.Errorf("RefreshPrefix with Insecure: %v", err)
	}
}

func TestCookies_ValidateWarnsAboutDomainWithoutHostPrefix(t *testing.T) {
	t.Parallel()
	var buf strings.Builder
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	if err := (identitygin.Cookies{Domain: "example.com", Logger: logger}).Validate(); err != nil {
		t.Fatal(err) // a warning, not an error: existing configs keep starting
	}
	if !strings.Contains(buf.String(), "sibling subdomain") {
		t.Errorf("log = %q, want the cookie-tossing warning", buf.String())
	}
	buf.Reset()
	if err := (identitygin.Cookies{Logger: logger}).Validate(); err != nil || buf.Len() != 0 {
		t.Errorf("host-only cookies: err %v, log %q", err, buf.String())
	}
}
