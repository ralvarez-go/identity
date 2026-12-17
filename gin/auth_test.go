package gin_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

var errRejected = identityauth.ErrTokenInvalid

// fakeAuth accepts exactly one PAT and one cookie token, and records which
// path was taken.
type fakeAuth struct {
	patCalls, cookieCalls atomic.Int32
}

// fakePerms resolves a fixed permission set per user and counts calls.
type fakePerms struct {
	byUser map[string][]string
	err    error
	calls  atomic.Int32
}

func (f *fakeAuth) AuthenticatePAT(_ context.Context, raw string) (identityauth.Claims, error) {
	f.patCalls.Add(1)
	if raw == "good-pat" {
		return identityauth.Claims{UserID: "pat-user", Subject: "pat-user"}, nil
	}
	return identityauth.Claims{}, errRejected
}

func (f *fakeAuth) ValidateAccessToken(_ context.Context, raw string) (identityauth.Claims, error) {
	f.cookieCalls.Add(1)
	if raw == "good-cookie" {
		return identityauth.Claims{UserID: "cookie-user", Subject: "cookie-user", TokenID: "jti"}, nil
	}
	return identityauth.Claims{}, errRejected
}

// serve runs one GET /x through RequireAuth and returns the recorder plus the
// claims the handler saw (zero when it was never reached).
func serve(
	t *testing.T,
	a identitygin.Authenticator,
	req func(*http.Request),
	opts ...identitygin.Option,
) (*httptest.ResponseRecorder, identityauth.Claims, bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	var seen identityauth.Claims
	reached := false
	r := gin.New()
	r.GET("/x", identitygin.RequireAuth(a, opts...), func(c *gin.Context) {
		reached = true
		seen, _ = identitygin.Claims(c)
		c.Status(http.StatusOK)
	})

	hr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
	req(hr)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, hr)

	return w, seen, reached
}

func TestRequireAuth_ValidBearerPAT(t *testing.T) {
	t.Parallel()
	a := &fakeAuth{}

	w, claims, reached := serve(t, a, func(r *http.Request) { r.Header.Set("Authorization", "Bearer good-pat") })

	if w.Code != http.StatusOK || !reached {
		t.Fatalf("status = %d reached = %v, want 200 and reached", w.Code, reached)
	}
	if claims.UserID != "pat-user" {
		t.Errorf("claims.UserID = %q, want pat-user", claims.UserID)
	}
	if a.cookieCalls.Load() != 0 {
		t.Error("cookie validation must not run for a Bearer request")
	}
}

func TestRequireAuth_ValidCookie(t *testing.T) {
	t.Parallel()
	a := &fakeAuth{}

	w, claims, _ := serve(t, a, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: identitygin.AccessCookieName, Value: "good-cookie"})
	})

	if w.Code != http.StatusOK || claims.UserID != "cookie-user" || claims.TokenID != "jti" {
		t.Fatalf("status = %d claims = %+v, want 200 with the cookie session's claims", w.Code, claims)
	}
	if a.patCalls.Load() != 0 {
		t.Error("PAT authentication must not run for a cookie request")
	}
}

func TestRequireAuth_BearerIsAuthoritative_BadPATNotMaskedByGoodCookie(t *testing.T) {
	t.Parallel()
	a := &fakeAuth{}

	w, _, reached := serve(t, a, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer revoked-pat")
		r.AddCookie(&http.Cookie{Name: identitygin.AccessCookieName, Value: "good-cookie"})
	})

	if w.Code != http.StatusUnauthorized || reached {
		t.Fatalf("status = %d reached = %v, want 401 and not reached", w.Code, reached)
	}
	if a.cookieCalls.Load() != 0 {
		t.Error("a Bearer header must not fall back to the cookie")
	}
}

func TestRequireAuth_Rejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		req  func(*http.Request)
		name string
	}{
		{name: "no credential", req: func(*http.Request) {}},
		{name: "bad cookie", req: func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: identitygin.AccessCookieName, Value: "nope"})
		}},
		{name: "empty cookie", req: func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: identitygin.AccessCookieName, Value: ""})
		}},
		{name: "non-bearer scheme", req: func(r *http.Request) { r.Header.Set("Authorization", "Basic good-pat") }},
		{name: "bad PAT", req: func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }},
		{name: "empty bearer token", req: func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, claims, reached := serve(t, &fakeAuth{}, tt.req)

			if w.Code != http.StatusUnauthorized || reached {
				t.Fatalf("status = %d reached = %v, want 401 and not reached", w.Code, reached)
			}
			if claims != (identityauth.Claims{}) {
				t.Errorf("claims = %+v, want zero", claims)
			}
		})
	}
}

func TestRequireAuth_DefaultUnauthorizedBody(t *testing.T) {
	t.Parallel()

	w, _, _ := serve(t, &fakeAuth{}, func(*http.Request) {})

	const want = `{"message":"unauthorized","status":401}`
	if got := w.Body.String(); got != want {
		t.Errorf("body = %s, want %s", got, want)
	}
}

func TestRequireAuth_WithUnauthorized_CustomResponse(t *testing.T) {
	t.Parallel()
	custom := func(c *gin.Context) { c.String(http.StatusTeapot, "nope") }

	w, _, reached := serve(t, &fakeAuth{}, func(*http.Request) {}, identitygin.WithUnauthorized(custom))

	if w.Code != http.StatusTeapot || w.Body.String() != "nope" || reached {
		t.Fatalf("status = %d body = %q reached = %v, want the custom response and an aborted chain",
			w.Code, w.Body.String(), reached)
	}
}

// TestRequireAuth_OutageIsServiceUnavailable settles the outage contract: a
// failure wrapping auth.ErrUnavailable is a 503 on both credential paths,
// never a 401 and never the 500 default, so an outage never looks like a
// logged-out user.
func TestRequireAuth_OutageIsServiceUnavailable(t *testing.T) {
	t.Parallel()

	outage := fmt.Errorf("session store: %w", identityauth.ErrUnavailable)
	quiet := identitygin.WithLogger(slog.New(slog.DiscardHandler))

	tests := []struct {
		req  func(*http.Request)
		a    identitygin.Authenticator
		name string
	}{
		{name: "pat", a: &stubAuth{patErr: outage}, req: func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer p")
		}},
		{name: "cookie", a: &stubAuth{sessErr: outage}, req: func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: identitygin.AccessCookieName, Value: "t"})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, claims, reached := serve(t, tt.a, tt.req, quiet)

			if w.Code != http.StatusServiceUnavailable || reached {
				t.Fatalf("status = %d reached = %v, want 503 and not reached", w.Code, reached)
			}
			if claims != (identityauth.Claims{}) {
				t.Errorf("claims = %+v, want zero", claims)
			}
		})
	}
}

// TestRequireAuth_OutageBypassesInternalError pins that the 503 answers before
// WithInternalError runs: the hook stays for unknown failures only, so an app
// that overrode it to recognize outages can drop the override.
func TestRequireAuth_OutageBypassesInternalError(t *testing.T) {
	t.Parallel()
	a := &stubAuth{patErr: fmt.Errorf("db: %w", identityauth.ErrUnavailable)}
	hooked := false
	quiet := identitygin.WithLogger(slog.New(slog.DiscardHandler))

	w, _, _ := serve(t, a, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer p")
	}, quiet, identitygin.WithInternalError(func(c *gin.Context) {
		hooked = true
		c.Status(http.StatusInternalServerError)
	}))

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", w.Code)
	}
	if hooked {
		t.Error("WithInternalError ran for an outage; the 503 must bypass it")
	}
}

func TestClaims_AbsentOutsideRequireAuth(t *testing.T) {
	t.Parallel()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())

	if _, ok := identitygin.Claims(c); ok {
		t.Error("Claims reported ok on a request that never ran RequireAuth")
	}
}

func (f *fakePerms) GetUserPermissions(_ context.Context, userID string) ([]string, error) {
	f.calls.Add(1)
	return f.byUser[userID], f.err
}

// servePerm runs GET /x through a stub that injects claims (or not) and then
// RequirePermissionWith, returning the recorder and whether the handler ran.
func servePerm(
	t *testing.T,
	p identitygin.PermissionResolver,
	cfg identitygin.PermissionConfig,
	withClaims bool,
	codes ...string,
) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	reached := false
	r := gin.New()
	r.GET("/x", func(c *gin.Context) {
		if withClaims {
			identitygin.SetClaimsForTest(c, identityauth.Claims{UserID: "u1"})
		}
	}, identitygin.RequirePermissionWith(p, cfg, codes...), func(c *gin.Context) {
		reached = true
		c.Status(http.StatusOK)
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil))

	return w, reached
}

func TestRequirePermission(t *testing.T) {
	t.Parallel()
	held := map[string][]string{"u1": {"users.read", "users.write"}}

	tests := []struct {
		resolveErr error
		name       string
		codes      []string
		wantStatus int
		withClaims bool
		wantReach  bool
	}{
		{
			name: "holds the single code", codes: []string{"users.read"},
			withClaims: true, wantStatus: 200, wantReach: true,
		},
		{
			name: "holds every code", codes: []string{"users.read", "users.write"},
			withClaims: true, wantStatus: 200, wantReach: true,
		},
		{
			name: "missing one of two", codes: []string{"users.read", "users.delete"},
			withClaims: true, wantStatus: 403,
		},
		{name: "missing the code", codes: []string{"admin.all"}, withClaims: true, wantStatus: 403},
		{name: "no codes only needs auth", withClaims: true, wantStatus: 200, wantReach: true},
		{name: "no claims", codes: []string{"users.read"}, wantStatus: 401},
		{
			name: "resolver failure fails closed", codes: []string{"users.read"},
			withClaims: true, resolveErr: errRejected, wantStatus: 500,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := &fakePerms{byUser: held, err: tt.resolveErr}

			w, reached := servePerm(t, p, identitygin.PermissionConfig{}, tt.withClaims, tt.codes...)

			if w.Code != tt.wantStatus || reached != tt.wantReach {
				t.Fatalf("status = %d reached = %v, want %d and reached = %v",
					w.Code, reached, tt.wantStatus, tt.wantReach)
			}
		})
	}
}

// servePermScoped runs GET /x with claims narrowed to scopes, then
// RequirePermissionWith.
func servePermScoped(
	t *testing.T, p identitygin.PermissionResolver, scopes []string, codes ...string,
) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	reached := false
	r := gin.New()
	r.GET("/x", func(c *gin.Context) {
		claims := identityauth.Claims{UserID: "u1"}
		if scopes != nil {
			claims.Scopes = &identityauth.PermissionScopes{Codes: scopes}
		}
		identitygin.SetClaimsForTest(c, claims)
	}, identitygin.RequirePermissionWith(p, identitygin.PermissionConfig{}, codes...), func(c *gin.Context) {
		reached = true
		c.Status(http.StatusOK)
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil))

	return w, reached
}

func TestRequirePermission_NarrowsToTheCredentialsScopes(t *testing.T) {
	t.Parallel()
	// The user holds both codes; the credential narrows to one of them.
	held := &fakePerms{byUser: map[string][]string{"u1": {"users.read", "users.write"}}}

	cases := []struct {
		name       string
		scopes     []string
		codes      []string
		wantStatus int
		wantReach  bool
	}{
		{
			name: "the scope covers the code", scopes: []string{"users.read"}, codes: []string{"users.read"},
			wantStatus: 200, wantReach: true,
		},
		{
			name: "the scope does not cover the code", scopes: []string{"users.read"}, codes: []string{"users.write"},
			wantStatus: 403,
		},
		{
			name: "no scopes narrows nothing", scopes: nil, codes: []string{"users.write"},
			wantStatus: 200, wantReach: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			w, reached := servePermScoped(t, held, c.scopes, c.codes...)
			if w.Code != c.wantStatus || reached != c.wantReach {
				t.Fatalf("status = %d reached = %v, want %d and reached = %v",
					w.Code, reached, c.wantStatus, c.wantReach)
			}
		})
	}
}

func TestRequirePermission_DefaultForbiddenBody(t *testing.T) {
	t.Parallel()

	w, _ := servePerm(t, &fakePerms{}, identitygin.PermissionConfig{}, true, "x")

	const want = `{"message":"forbidden","status":403}`
	if got := w.Body.String(); got != want {
		t.Errorf("body = %s, want %s", got, want)
	}
}

func TestRequirePermissionWith_CustomResponses(t *testing.T) {
	t.Parallel()
	cfg := identitygin.PermissionConfig{
		Unauthorized:  func(c *gin.Context) { c.String(http.StatusTeapot, "u") },
		Forbidden:     func(c *gin.Context) { c.String(http.StatusGone, "f") },
		InternalError: func(c *gin.Context) { c.String(http.StatusBadGateway, "e") },
	}

	tests := []struct {
		perms      *fakePerms
		name       string
		wantBody   string
		wantStatus int
		withClaims bool
	}{
		{name: "unauthorized", perms: &fakePerms{}, wantStatus: http.StatusTeapot, wantBody: "u"},
		{name: "forbidden", perms: &fakePerms{}, withClaims: true, wantStatus: http.StatusGone, wantBody: "f"},
		{
			name: "internal", perms: &fakePerms{err: errRejected}, withClaims: true,
			wantStatus: http.StatusBadGateway, wantBody: "e",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, reached := servePerm(t, tt.perms, cfg, tt.withClaims, "x")

			if w.Code != tt.wantStatus || w.Body.String() != tt.wantBody || reached {
				t.Fatalf("status = %d body = %q reached = %v, want %d %q and an aborted chain",
					w.Code, w.Body.String(), reached, tt.wantStatus, tt.wantBody)
			}
		})
	}
}

func TestRequirePermission_WorksBehindRequireAuth(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	perms := &fakePerms{byUser: map[string][]string{"cookie-user": {"reports.view"}}}

	r := gin.New()
	r.GET("/x", identitygin.RequireAuth(&fakeAuth{}), identitygin.RequirePermission(perms, "reports.view"),
		func(c *gin.Context) { c.Status(http.StatusOK) })

	hr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
	hr.AddCookie(&http.Cookie{Name: identitygin.AccessCookieName, Value: "good-cookie"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, hr)

	if w.Code != http.StatusOK || perms.calls.Load() != 1 {
		t.Fatalf("status = %d resolver calls = %d, want 200 and 1", w.Code, perms.calls.Load())
	}
}

func TestDeviceInfo(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	var got identityauth.DeviceInfo
	r := gin.New()
	r.GET("/x", func(c *gin.Context) { got = identitygin.DeviceInfo(c) })

	hr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
	hr.Header.Set("User-Agent", "test-agent/1.0")
	hr.RemoteAddr = "203.0.113.7:4321"
	r.ServeHTTP(httptest.NewRecorder(), hr)

	want := identityauth.DeviceInfo{UserAgent: "test-agent/1.0", IP: "203.0.113.7"}
	if got != want {
		t.Errorf("DeviceInfo = %+v, want %+v", got, want)
	}
}
