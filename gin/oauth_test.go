package gin_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

var (
	_ identitygin.OAuthSignIn    = (*identity.Service)(nil)
	_ identitygin.OAuthLinker    = (*identity.Service)(nil)
	_ identitygin.LinkedAccounts = (*identity.Service)(nil)
)

type stubOAuth struct {
	err     error
	begin   identity.OAuthBegin
	gotArgs []string
	outcome identity.OAuthOutcome
}

func (s *stubOAuth) BeginOAuth(_ context.Context, provider, returnTo string) (identity.OAuthBegin, error) {
	s.gotArgs = []string{provider, returnTo}

	return s.begin, s.err
}

func (s *stubOAuth) BeginOAuthLink(
	_ context.Context,
	claims identityauth.Claims,
	provider, returnTo string,
) (identity.OAuthBegin, error) {
	s.gotArgs = []string{claims.UserID, provider, returnTo}

	return s.begin, s.err
}

func (s *stubOAuth) FinishOAuth(
	_ context.Context,
	provider, code, state, binding string,
	_ identityauth.DeviceInfo,
) (identity.OAuthOutcome, error) {
	s.gotArgs = []string{provider, code, state, binding}

	return s.outcome, s.err
}

func oauthRoutes(s *stubOAuth, secure bool) identitygin.OAuthRoutes {
	return identitygin.OAuthRoutes{
		SignIn:     s,
		Linker:     s,
		Cookies:    identitygin.Cookies{Insecure: !secure, AccessTTL: 60, RefreshTTL: 600},
		SuccessURL: "/home",
		TwoFAURL:   "/2fa",
		ErrorURL:   "/login",
		Options:    []identitygin.Option{identitygin.WithLogger(slog.New(slog.DiscardHandler))},
	}
}

func oauthEngine(t *testing.T, routes identitygin.OAuthRoutes) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if err := routes.RegisterSignIn(r.Group("/auth")); err != nil {
		t.Fatal(err)
	}
	authed := r.Group("/auth", identitygin.RequireAuth(&stubAuth{}), identitygin.RequireSession())
	if err := routes.RegisterLink(authed); err != nil {
		t.Fatal(err)
	}

	return r
}

func get(t *testing.T, r http.Handler, target string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	return do(t, r, http.MethodGet, target, hdr)
}

func TestOAuthRoutes_Register(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	g := gin.New().Group("/")
	good := oauthRoutes(&stubOAuth{}, true)
	noSvc := good
	noSvc.SignIn = nil
	noURL := good
	noURL.TwoFAURL = ""
	badCookies := good
	badCookies.Cookies = identitygin.Cookies{HostPrefix: true, Insecure: true}
	noLinker := good
	noLinker.Linker = nil
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"ok":          {good.RegisterSignIn(g), nil},
		"no service":  {noSvc.RegisterSignIn(g), identitygin.ErrRoutesConfig},
		"no url":      {noURL.RegisterSignIn(g), identitygin.ErrRoutesConfig},
		"cookies":     {badCookies.RegisterSignIn(g), identitygin.ErrCookiesConfig},
		"no linker":   {noLinker.RegisterLink(g), identitygin.ErrRoutesConfig},
		"link ok":     {good.RegisterLink(g), nil},
		"link cookie": {badCookies.RegisterLink(g), identitygin.ErrCookiesConfig},
	} {
		if !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: %v, want %v", name, tc.err, tc.want)
		}
	}
}

func TestOAuthRoutes_BeginSetsTheBindingCookie(t *testing.T) {
	t.Parallel()
	s := &stubOAuth{begin: identity.OAuthBegin{URL: "https://idp/auth?x=1", State: "st", Binding: "bind"}}
	w := get(t, oauthEngine(t, oauthRoutes(s, true)), "/auth/oauth/google?return_to=/x", nil)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "https://idp/auth?x=1" {
		t.Fatalf("begin: %d %q", w.Code, w.Header().Get("Location"))
	}
	if s.gotArgs[0] != "google" || s.gotArgs[1] != "/x" {
		t.Errorf("service got %v", s.gotArgs)
	}
	cookie := strings.Join(w.Header().Values("Set-Cookie"), "|")
	for _, want := range []string{"__Host-oauth_binding=bind", "Path=/", "HttpOnly", "Secure", "SameSite=Lax", "Max-Age=600"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("cookie %q lacks %q", cookie, want)
		}
	}
	if strings.Contains(cookie, "Domain") {
		t.Errorf("__Host- cookie carries a Domain: %q", cookie)
	}

	// Plain HTTP (development): no __Host- prefix, no Secure.
	w = get(t, oauthEngine(t, oauthRoutes(s, false)), "/auth/oauth/google", nil)
	cookie = w.Header().Get("Set-Cookie")
	if !strings.HasPrefix(cookie, "oauth_binding=bind") || strings.Contains(cookie, "Secure") {
		t.Errorf("dev cookie %q", cookie)
	}
}

func TestOAuthRoutes_BeginErrorsRedirectToTheErrorURL(t *testing.T) {
	t.Parallel()
	for err, code := range map[error]string{
		identityauth.ErrOAuthProviderUnknown:                  "unknown_provider",
		identityauth.ErrOAuthReturnToNotTrusted:               "return_to_not_trusted",
		identity.ErrRateLimited:                               "rate_limited",
		identityauth.ErrUnavailable:                           "temporarily_unavailable",
		errors.New("pq: secret dsn"):                          "server_error",
		&identity.RateLimitedError{Flow: "x"}:                 "rate_limited",
		identityauth.ErrUnsupported:                           "server_error",
		identityauth.ErrOAuthAccountNotLinked:                 "account_not_linked",
		identityauth.ErrOAuthSignUpDisabled:                   "signup_disabled",
		identityauth.ErrOAuthStateInvalid:                     "invalid_state",
		identityauth.ErrOAuthExchangeFailed:                   "exchange_failed",
		identityauth.ErrUserInactive:                          "account_inactive",
		identityauth.ErrAccountAlreadyLinked:                  "already_linked",
		errors.Join(errors.New("x"), identity.ErrRateLimited): "rate_limited",
	} {
		w := get(t, oauthEngine(t, oauthRoutes(&stubOAuth{err: err}, true)), "/auth/oauth/google", nil)
		loc := w.Header().Get("Location")
		if w.Code != http.StatusFound || loc != "/login?error="+code || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%v: %d %q, want /login?error=%s", err, w.Code, loc, code)
		}
		if strings.Contains(loc, "secret") {
			t.Errorf("error text leaked: %q", loc)
		}
	}
}

func TestOAuthRoutes_Callback(t *testing.T) {
	t.Parallel()
	pair := identityauth.TokenPair{Access: "acc", Refresh: "ref"}
	hdr := map[string]string{"Cookie": "__Host-oauth_binding=bind"}

	// Sign-in: cookies set, binding cleared, redirect to the flow's return_to.
	s := &stubOAuth{outcome: identity.OAuthOutcome{ReturnTo: "/back", Result: identityauth.Result{Pair: &pair}}}
	w := get(t, oauthEngine(t, oauthRoutes(s, true)), "/auth/oauth/google/callback?code=c&state=st", hdr)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/back" {
		t.Fatalf("sign-in: %d %q", w.Code, w.Header().Get("Location"))
	}
	if got := s.gotArgs; got[0] != "google" || got[1] != "c" || got[2] != "st" || got[3] != "bind" {
		t.Errorf("finish got %v", got)
	}
	cookies := strings.Join(w.Header().Values("Set-Cookie"), "|")
	for _, want := range []string{"access_token=acc", "refresh_token=ref", "__Host-oauth_binding=;"} {
		if !strings.Contains(cookies, want) {
			t.Errorf("cookies %q lack %q", cookies, want)
		}
	}
	if !strings.Contains(cookies, "Max-Age=0") { // net/http writes Max-Age=0 for a negative MaxAge
		t.Errorf("binding cookie not expired: %q", cookies)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", w.Header().Get("Cache-Control"))
	}

	// No return_to: SuccessURL.
	s = &stubOAuth{outcome: identity.OAuthOutcome{Result: identityauth.Result{Pair: &pair}}}
	w = get(t, oauthEngine(t, oauthRoutes(s, true)), "/auth/oauth/google/callback?code=c&state=st", hdr)
	if w.Header().Get("Location") != "/home" {
		t.Errorf("default destination %q", w.Header().Get("Location"))
	}

	// A link signs nobody in: no session cookies.
	s = &stubOAuth{outcome: identity.OAuthOutcome{Link: true, ReturnTo: "/settings"}}
	w = get(t, oauthEngine(t, oauthRoutes(s, true)), "/auth/oauth/google/callback?code=c&state=st", hdr)
	if w.Header().Get("Location") != "/settings" ||
		strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), "|"), "access_token") {
		t.Errorf("link: %q %v", w.Header().Get("Location"), w.Header().Values("Set-Cookie"))
	}

	// TOTP: the pre-auth token rides in the fragment, never the query.
	s = &stubOAuth{
		outcome: identity.OAuthOutcome{
			ReturnTo: "/back",
			Result:   identityauth.Result{NeedsTwoFA: true, PreAuthToken: "pre"},
		},
	}
	w = get(t, oauthEngine(t, oauthRoutes(s, true)), "/auth/oauth/google/callback?code=c&state=st", hdr)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || u.Path != "/2fa" || u.Fragment != "pre_auth_token=pre" || u.Query().Get("return_to") != "/back" ||
		strings.Contains(u.RawQuery, "pre_auth") {
		t.Errorf("2fa redirect %q (%v)", w.Header().Get("Location"), err)
	}
	if strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), "|"), "access_token") {
		t.Errorf("2FA user got session cookies")
	}

	// The provider refused: no service call.
	s = &stubOAuth{}
	w = get(t, oauthEngine(t, oauthRoutes(s, true)), "/auth/oauth/google/callback?error=access_denied&state=st", hdr)
	if w.Header().Get("Location") != "/login?error=access_denied" || s.gotArgs != nil {
		t.Errorf("denied: %q %v", w.Header().Get("Location"), s.gotArgs)
	}

	// A failed finish: error redirect, binding still cleared, no session.
	s = &stubOAuth{err: identityauth.ErrOAuthStateInvalid}
	w = get(t, oauthEngine(t, oauthRoutes(s, true)), "/auth/oauth/google/callback?code=c&state=bad", hdr)
	cookies = strings.Join(w.Header().Values("Set-Cookie"), "|")
	if w.Header().Get("Location") != "/login?error=invalid_state" || strings.Contains(cookies, "access_token") ||
		!strings.Contains(cookies, "__Host-oauth_binding=;") {
		t.Errorf("failed finish: %q %q", w.Header().Get("Location"), cookies)
	}

	// An outcome with neither tokens nor 2FA is a server error, not a login.
	w = get(t, oauthEngine(t, oauthRoutes(&stubOAuth{}, true)), "/auth/oauth/google/callback?code=c&state=st", hdr)
	if w.Header().Get("Location") != "/login?error=server_error" {
		t.Errorf("empty outcome: %q", w.Header().Get("Location"))
	}
}

func TestOAuthRoutes_Link(t *testing.T) {
	t.Parallel()
	s := &stubOAuth{begin: identity.OAuthBegin{URL: "https://idp/auth", Binding: "bind"}}
	r := oauthEngine(t, oauthRoutes(s, true))
	hdr := map[string]string{"Cookie": "access_token=x"}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/oauth/github/link",
		strings.NewReader(`{"return_to":"/settings"}`))
	req.Header.Set("Cookie", hdr["Cookie"])
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"url":"https://idp/auth"`) {
		t.Fatalf("link: %d %s", w.Code, w.Body)
	}
	if got := s.gotArgs; got[0] != "u" || got[1] != "github" || got[2] != "/settings" {
		t.Errorf("service got %v", got)
	}
	if !strings.Contains(w.Header().Get("Set-Cookie"), "__Host-oauth_binding=bind") {
		t.Errorf("binding cookie: %q", w.Header().Get("Set-Cookie"))
	}

	// No body is fine; not signed in is 401; a stale session is 401.
	if w := do(t, r, http.MethodPost, "/auth/oauth/github/link", hdr); w.Code != http.StatusOK {
		t.Errorf("empty body: %d", w.Code)
	}
	if w := do(t, r, http.MethodPost, "/auth/oauth/github/link", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", w.Code)
	}
	stale := &stubOAuth{err: identityauth.ErrStaleSession}
	if w := do(
		t,
		oauthEngine(t, oauthRoutes(stale, true)),
		http.MethodPost,
		"/auth/oauth/github/link",
		hdr,
	); w.Code != http.StatusUnauthorized ||
		len(w.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("stale: %d %v", w.Code, w.Header())
	}
}
