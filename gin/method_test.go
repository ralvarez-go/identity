package gin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"go.ralva.dev/lib/http/rest/problem"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/scope"

	identitygin "go.ralva.dev/identity/gin"
)

const testJWT = "aaa.bbb.ccc"

// stubAuth returns the configured error/claims per path.
// claimsAuth authenticates any bearer token as user "u", acting for actor.
type claimsAuth struct{ actor string }

type stubAuth struct {
	patErr, sessErr     error
	patCalls, sessCalls atomic.Int32
}

func (s *stubAuth) AuthenticatePAT(context.Context, string) (identityauth.Claims, error) {
	s.patCalls.Add(1)
	return identityauth.Claims{UserID: "u"}, s.patErr
}

func (s *stubAuth) ValidateAccessToken(context.Context, string) (identityauth.Claims, error) {
	s.sessCalls.Add(1)
	return identityauth.Claims{UserID: "u"}, s.sessErr
}

func do(t *testing.T, r http.Handler, method, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func engine(mw ...gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	mw = append(slices.Clip(mw), func(c *gin.Context) {
		c.String(http.StatusOK, identitygin.AuthMethod(c).String())
	})
	r.Any("/x", mw...)
	return r
}

func TestRequireAuth_InfrastructureErrorIs500(t *testing.T) {
	t.Parallel()
	outage := errors.New("valkey: connection refused")
	for name, tc := range map[string]struct {
		a   *stubAuth
		hdr map[string]string
	}{
		"pat":     {&stubAuth{patErr: outage}, map[string]string{"Authorization": "Bearer p"}},
		"session": {&stubAuth{sessErr: outage}, map[string]string{"Cookie": "access_token=x"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := do(t, engine(identitygin.RequireAuth(tc.a, identitygin.WithLogger(slog.New(slog.DiscardHandler)))),
				http.MethodGet, "/x", tc.hdr)
			if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "valkey") {
				t.Fatalf("status = %d body = %s, want sanitized 500", w.Code, w.Body)
			}
		})
	}
}

func TestRequireAuth_RejectionsAre401(t *testing.T) {
	t.Parallel()
	for _, e := range []error{
		identityauth.ErrTokenInvalid, identityauth.ErrTokenExpired, identityauth.ErrTokenRevoked,
		identityauth.ErrUserInactive, pat.ErrNotFound, pat.ErrRevoked, pat.ErrExpired,
		identity.ErrPATsNotConfigured, fmt.Errorf("app: wrapped: %w", pat.ErrRevoked),
	} {
		a := &stubAuth{patErr: e}
		w := do(
			t,
			engine(identitygin.RequireAuth(a)),
			http.MethodGet,
			"/x",
			map[string]string{"Authorization": "Bearer p"},
		)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%v: status = %d, want 401", e, w.Code)
		}
	}
}

func TestRequireAuth_WithInternalErrorAndProblem(t *testing.T) {
	t.Parallel()
	a := &stubAuth{patErr: errors.New("db down")}
	quiet := identitygin.WithLogger(slog.New(slog.DiscardHandler))
	hdr := map[string]string{"Authorization": "Bearer p"}

	custom := engine(identitygin.RequireAuth(a, quiet, identitygin.WithInternalError(func(c *gin.Context) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"custom": true})
	})))
	if w := do(t, custom, http.MethodGet, "/x", hdr); w.Code != http.StatusServiceUnavailable {
		t.Errorf("custom internal error status = %d, want 503", w.Code)
	}

	prob := engine(identitygin.RequireAuth(a, quiet, identitygin.WithProblem()))
	w := do(t, prob, http.MethodGet, "/x", hdr)
	if ct := w.Header().Get("Content-Type"); ct != problem.ContentType || w.Code != http.StatusInternalServerError {
		t.Errorf("problem 500: status = %d content-type = %q", w.Code, ct)
	}

	w = do(t, engine(identitygin.RequireAuth(a, identitygin.WithProblem())), http.MethodGet, "/x", nil)
	var p problem.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Status != http.StatusUnauthorized {
		t.Errorf("problem 401 body = %s (%v)", w.Body, err)
	}

	// Default stays the legacy envelope.
	w = do(t, engine(identitygin.RequireAuth(a)), http.MethodGet, "/x", nil)
	if w.Body.String() != `{"message":"unauthorized","status":401}` &&
		!strings.Contains(w.Body.String(), `"status":401`) {
		t.Errorf("default body = %s", w.Body)
	}
	if strings.Contains(w.Header().Get("Content-Type"), "problem") {
		t.Error("default body must not be problem+json")
	}
}

func TestAuthMethodAndBearerScheme(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{"Bearer", "bearer", "BEARER", "bEaReR"} {
		a := &stubAuth{}
		w := do(
			t,
			engine(identitygin.RequireAuth(a)),
			http.MethodGet,
			"/x",
			map[string]string{"Authorization": scheme + " tok"},
		)
		if w.Code != http.StatusOK || w.Body.String() != "pat" {
			t.Errorf("%s: status = %d body = %q, want 200 pat", scheme, w.Code, w.Body)
		}
	}
	w := do(
		t,
		engine(identitygin.RequireAuth(&stubAuth{})),
		http.MethodGet,
		"/x",
		map[string]string{"Cookie": "access_token=x"},
	)
	if w.Body.String() != "session" {
		t.Errorf("cookie method = %q, want session", w.Body)
	}
}

func TestAuthMethod_NoMiddlewareIsNone(t *testing.T) {
	t.Parallel()
	w := do(t, engine(), http.MethodGet, "/x", nil)
	if w.Body.String() != "none" {
		t.Errorf("method = %q, want none", w.Body)
	}
}

func TestBearerSession(t *testing.T) {
	t.Parallel()
	hdr := map[string]string{"Authorization": "Bearer " + testJWT}

	// Off by default: JWT goes straight to the PAT path.
	a := &stubAuth{}
	if w := do(
		t,
		engine(identitygin.RequireAuth(a)),
		http.MethodGet,
		"/x",
		hdr,
	); a.sessCalls.Load() != 0 ||
		w.Body.String() != "pat" {
		t.Errorf("default: sessCalls = %d method = %q", a.sessCalls.Load(), w.Body)
	}

	// On: valid session JWT is a session.
	a = &stubAuth{}
	if w := do(
		t,
		engine(identitygin.RequireAuth(a, identitygin.WithBearerSession())),
		http.MethodGet,
		"/x",
		hdr,
	); w.Body.String() != "session" ||
		a.patCalls.Load() != 0 {
		t.Errorf("valid jwt: method = %q patCalls = %d", w.Body, a.patCalls.Load())
	}

	// On: not a valid JWT falls back to PAT.
	a = &stubAuth{sessErr: identityauth.ErrTokenInvalid}
	if w := do(
		t,
		engine(identitygin.RequireAuth(a, identitygin.WithBearerSession())),
		http.MethodGet,
		"/x",
		hdr,
	); w.Body.String() != "pat" {
		t.Errorf("fallback: method = %q", w.Body)
	}

	// On: revoked JWT is rejected with no PAT lookup.
	a = &stubAuth{sessErr: identityauth.ErrTokenRevoked}
	if w := do(
		t,
		engine(identitygin.RequireAuth(a, identitygin.WithBearerSession())),
		http.MethodGet,
		"/x",
		hdr,
	); w.Code != http.StatusUnauthorized ||
		a.patCalls.Load() != 0 {
		t.Errorf("revoked: status = %d patCalls = %d", w.Code, a.patCalls.Load())
	}

	// On: a plain PAT is never tried as a JWT.
	a = &stubAuth{}
	do(
		t,
		engine(identitygin.RequireAuth(a, identitygin.WithBearerSession())),
		http.MethodGet,
		"/x",
		map[string]string{"Authorization": "Bearer pat_abc"},
	)
	if a.sessCalls.Load() != 0 {
		t.Error("non-JWT bearer must not be validated as a session token")
	}
}

func TestRequireSession(t *testing.T) {
	t.Parallel()
	r := func(opts ...identitygin.Option) *gin.Engine {
		return engine(identitygin.RequireAuth(&stubAuth{}), identitygin.RequireSession(opts...))
	}
	if w := do(t, r(), http.MethodGet, "/x", map[string]string{"Cookie": "access_token=x"}); w.Code != http.StatusOK {
		t.Errorf("session status = %d, want 200", w.Code)
	}
	if w := do(
		t,
		r(),
		http.MethodGet,
		"/x",
		map[string]string{"Authorization": "Bearer p"},
	); w.Code != http.StatusForbidden {
		t.Errorf("pat status = %d, want 403", w.Code)
	}
	w := do(t, r(identitygin.WithProblem()), http.MethodGet, "/x", map[string]string{"Authorization": "Bearer p"})
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != problem.ContentType {
		t.Errorf("problem 403: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	// Without RequireAuth: 401.
	if w := do(t, engine(identitygin.RequireSession()), http.MethodGet, "/x", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no auth status = %d, want 401", w.Code)
	}
}

func TestAbortError(t *testing.T) {
	t.Parallel()
	quiet := identitygin.WithLogger(slog.New(slog.DiscardHandler))
	tests := []struct {
		err    error
		status int
	}{
		{identityauth.ErrLockedOut, http.StatusTooManyRequests},
		{identityauth.ErrChallengeRequired, http.StatusPreconditionRequired},
		{identityauth.ErrUnavailable, http.StatusServiceUnavailable},
		{&identity.RateLimitedError{Flow: identity.FlowMagicLink}, http.StatusTooManyRequests},
		{identityauth.ErrStaleSession, http.StatusUnauthorized},
		{identityauth.ErrTokenRotated, http.StatusUnauthorized},
		{identityauth.ErrImpersonated, http.StatusForbidden},
		{identityauth.ErrImpersonationDenied, http.StatusForbidden},
		{identityauth.ErrNotImpersonating, http.StatusConflict},
		{identityauth.ErrPasswordBreached, http.StatusUnprocessableEntity},
		{identityauth.ErrPasswordDenied, http.StatusUnprocessableEntity},
		{identityauth.ErrOAuthStateInvalid, http.StatusBadRequest},
		{identityauth.ErrOAuthExchangeFailed, http.StatusUnauthorized},
		{identityauth.ErrOAuthSignUpDisabled, http.StatusForbidden},
		{identityauth.ErrOAuthReturnToNotTrusted, http.StatusUnprocessableEntity},
		{identityauth.ErrAccountNotFound, http.StatusNotFound},
		{identityauth.ErrAccountAlreadyLinked, http.StatusConflict},
		{identityauth.ErrLastSignInMethod, http.StatusConflict},
		{fmt.Errorf("x: %w", identityauth.ErrTokenExpired), http.StatusUnauthorized},
		{identityauth.ErrTokenRevoked, http.StatusUnauthorized},
		{identityauth.ErrInvalidCredentials, http.StatusUnauthorized},
		{identityauth.ErrUserInactive, http.StatusForbidden},
		{identityauth.ErrEmailTaken, http.StatusConflict},
		{pat.ErrInvalidName, http.StatusUnprocessableEntity},
		{identityauth.ErrRoleNotFound, http.StatusNotFound},
		{identityauth.ErrApplicationMismatch, http.StatusUnauthorized},
		{identityauth.ErrNotMember, http.StatusForbidden},
		{identityauth.ErrSharedScopeDenied, http.StatusForbidden},
		{scope.ErrNoPool, http.StatusInternalServerError},
		{scope.ErrNoApplication, http.StatusInternalServerError},
		{errors.New("pq: secret dsn"), http.StatusInternalServerError},
	}
	for _, tc := range tests {
		gin.SetMode(gin.TestMode)
		r := gin.New()
		r.GET("/x", func(c *gin.Context) {
			identitygin.AbortError(
				c,
				tc.err,
				quiet,
				identitygin.WithRetryAfter(90*time.Second+time.Millisecond),
				identitygin.WithProblem(),
			)
		})
		w := do(t, r, http.MethodGet, "/x", nil)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "secret") ||
			w.Header().Get("Content-Type") != problem.ContentType {
			t.Errorf(
				"%v: status = %d ct = %q body = %s, want %d",
				tc.err,
				w.Code,
				w.Header().Get("Content-Type"),
				w.Body,
				tc.status,
			)
		}
		if ra := w.Header().
			Get("Retry-After"); (tc.status == http.StatusTooManyRequests) != (ra != "") ||
			(ra != "" && ra != "91") {
			t.Errorf("%v: Retry-After = %q", tc.err, ra)
		}
	}
}

func TestAbortError_LegacyBodyAndMapper(t *testing.T) {
	t.Parallel()
	errShort := errors.New("password too short")
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/x", func(c *gin.Context) {
		identitygin.AbortError(
			c,
			fmt.Errorf("w: %w", errShort),
			identitygin.WithErrorMapper(func(err error) (problem.Problem, bool) {
				if errors.Is(err, errShort) {
					return problem.FromStatus(http.StatusUnprocessableEntity, "password too short"), true
				}
				return problem.Problem{}, false
			}),
		)
	})
	w := do(t, r, http.MethodGet, "/x", nil)
	var body map[string]any
	if err := json.Unmarshal(
		w.Body.Bytes(),
		&body,
	); err != nil || w.Code != 422 || body["message"] != "password too short" ||
		body["status"] != float64(422) {
		t.Errorf("status = %d body = %s", w.Code, w.Body)
	}
}

func TestRequireSameOrigin(t *testing.T) {
	t.Parallel()
	mw, err := identitygin.RequireSameOrigin(
		identitygin.SameOriginConfig{AllowedOrigins: []string{"https://App.example.com/"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct { //nolint:govet // readable literal order over packing
		name   string
		method string
		hdr    map[string]string
		want   int
	}{
		{"safe method no headers", http.MethodGet, nil, 200},
		{"same-origin", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-origin"}, 200},
		{"none", http.MethodPost, map[string]string{"Sec-Fetch-Site": "none"}, 200},
		{"cross-site", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{
			"cross-site allowed origin", http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://app.example.com"}, 200,
		},
		{
			"same-site evil origin", http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://evil.example.com"}, 403,
		},
		{"no sec-fetch allowed origin", http.MethodDelete, map[string]string{"Origin": "https://app.example.com"}, 200},
		{"no sec-fetch null origin", http.MethodPost, map[string]string{"Origin": "null"}, 403},
		{"no headers cookie client", http.MethodPost, nil, 403},
		{
			"no headers dummy bearer, no RequireAuth", http.MethodPost,
			map[string]string{"Authorization": "bearer tok"}, 403,
		},
		{
			"cross-site dummy bearer, no RequireAuth", http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "cross-site", "Authorization": "Bearer tok"}, 403,
		},
	}
	for _, tc := range tests {
		if w := do(t, engine(mw), tc.method, "/x", tc.hdr); w.Code != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, w.Code, tc.want)
		}
	}

	pm, _ := identitygin.RequireSameOrigin(identitygin.SameOriginConfig{}, identitygin.WithProblem())
	if w := do(
		t,
		engine(pm),
		http.MethodPost,
		"/x",
		nil,
	); w.Code != 403 ||
		w.Header().Get("Content-Type") != problem.ContentType {
		t.Errorf("problem rejection: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
}

func TestRequireSameOrigin_BadConfig(t *testing.T) {
	t.Parallel()
	for _, o := range []string{"*", "app.example.com", "https://app.example.com/path", "ftp://x"} {
		if _, err := identitygin.RequireSameOrigin(
			identitygin.SameOriginConfig{AllowedOrigins: []string{o}},
		); !errors.Is(
			err,
			identitygin.ErrSameOriginConfig,
		) {
			t.Errorf("%q: err = %v, want ErrSameOriginConfig", o, err)
		}
	}
}

func TestRequireSameOrigin_BearerExemptOnlyWhenAuthenticatedByBearer(t *testing.T) {
	t.Parallel()
	same, err := identitygin.RequireSameOrigin(identitygin.SameOriginConfig{})
	if err != nil {
		t.Fatal(err)
	}
	cross := map[string]string{"Sec-Fetch-Site": "cross-site"}
	with := func(extra map[string]string) map[string]string {
		h := maps.Clone(cross)
		maps.Copy(h, extra)

		return h
	}
	tests := []struct {
		hdr  map[string]string
		name string
		mw   []gin.HandlerFunc
		want int
	}{
		{
			name: "PAT bearer after RequireAuth",
			mw:   []gin.HandlerFunc{identitygin.RequireAuth(&stubAuth{}), same},
			hdr:  with(map[string]string{"Authorization": "Bearer tok"}), want: 200,
		},
		{
			name: "session JWT bearer after RequireAuth",
			mw:   []gin.HandlerFunc{identitygin.RequireAuth(&stubAuth{}, identitygin.WithBearerSession()), same},
			hdr:  with(map[string]string{"Authorization": "Bearer " + testJWT}), want: 200,
		},
		{
			name: "cookie session cross-site",
			mw:   []gin.HandlerFunc{identitygin.RequireAuth(&stubAuth{}), same},
			hdr:  with(map[string]string{"Cookie": "access_token=x"}), want: 403,
		},
		{
			name: "dummy bearer on cookie route without RequireAuth",
			mw:   []gin.HandlerFunc{same},
			hdr:  with(map[string]string{"Authorization": "Bearer junk", "Cookie": "refresh_token=x"}), want: 403,
		},
	}
	for _, tc := range tests {
		if w := do(t, engine(tc.mw...), http.MethodPost, "/x", tc.hdr); w.Code != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, w.Code, tc.want)
		}
	}
}

func TestBearerParsing_AnyWhitespace(t *testing.T) {
	t.Parallel()
	for name, hdr := range map[string]string{
		"tab":          "Bearer\ttok",
		"double space": "Bearer  tok",
		"trailing":     "Bearer tok ",
	} {
		w := do(t, engine(identitygin.RequireAuth(&stubAuth{})), http.MethodGet, "/x",
			map[string]string{"Authorization": hdr})
		if w.Code != http.StatusOK || w.Body.String() != "pat" {
			t.Errorf("%s: status = %d body = %q, want 200 pat", name, w.Code, w.Body)
		}
	}
}

func TestBearerParsing_FirstHeaderOnly(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
	req.Header.Add("Authorization", "Bearer first")
	req.Header.Add("Authorization", "Bearer second")
	a := &stubAuth{}
	w := httptest.NewRecorder()
	engine(identitygin.RequireAuth(a)).ServeHTTP(w, req)
	if w.Code != http.StatusOK || a.patCalls.Load() != 1 {
		t.Errorf("status = %d patCalls = %d", w.Code, a.patCalls.Load())
	}
}

func TestContextKeys_ForgedStringKeyDoesNotSpoofAuthMethod(t *testing.T) {
	t.Parallel()
	forge := func(c *gin.Context) { c.Set("auth_method", identitygin.MethodPAT) }
	w := do(t, engine(forge), http.MethodGet, "/x", nil)
	if w.Body.String() != "none" {
		t.Errorf("forged method accepted: %q", w.Body)
	}
	same, _ := identitygin.RequireSameOrigin(identitygin.SameOriginConfig{})
	w = do(t, engine(forge, same), http.MethodPost, "/x", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if w.Code != 403 {
		t.Errorf("forged method bypassed CSRF: %d", w.Code)
	}
}

func TestClaims_ReadsTypedKeyAndIgnoresStringKeys(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	var got identityauth.Claims
	var ok bool
	r := gin.New()
	r.GET("/x", identitygin.RequireAuth(&stubAuth{}), func(c *gin.Context) {
		got, ok = identitygin.Claims(c)
		// A string key, even the old one, must not spoof the typed key.
		c.Set("auth_claims", identityauth.Claims{UserID: "attacker"})
		got, ok = identitygin.Claims(c)
	})
	do(t, r, http.MethodGet, "/x", map[string]string{"Authorization": "Bearer tok"})
	if !ok || got.UserID != "u" {
		t.Errorf("claims = %+v ok = %v, want user u", got, ok)
	}
}

func TestAbortError_RateLimitedCarriesItsOwnRetryAfter(t *testing.T) {
	t.Parallel()
	quiet := identitygin.WithLogger(slog.New(slog.DiscardHandler))
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/x", func(c *gin.Context) {
		identitygin.AbortError(
			c,
			fmt.Errorf(
				"wrapped: %w",
				&identity.RateLimitedError{Flow: identity.FlowMagicLink, RetryAfter: 30 * time.Second},
			),
			quiet,
			identitygin.WithRetryAfter(time.Hour),
		)
	})
	w := do(t, r, http.MethodGet, "/x", nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "30" {
		t.Errorf("status = %d, Retry-After = %q, want 429 and 30", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestRequireSameOrigin_DefaultPortIsDropped(t *testing.T) {
	t.Parallel()
	mw, err := identitygin.RequireSameOrigin(identitygin.SameOriginConfig{
		AllowedOrigins: []string{
			"https://app.example.com:443",
			"http://dev.example.com:80",
			"https://alt.example.com:8443",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for origin, want := range map[string]int{
		"https://app.example.com":      200,
		"https://app.example.com:443":  200,
		"http://dev.example.com":       200,
		"https://alt.example.com:8443": 200,
		"https://alt.example.com":      403, // not the same origin as :8443
		"http://app.example.com":       403, // other scheme
		"https://app.example.com:80":   403,
	} {
		hdr := map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": origin}
		if w := do(t, engine(mw), http.MethodPost, "/x", hdr); w.Code != want {
			t.Errorf("Origin %s: %d, want %d", origin, w.Code, want)
		}
	}
}

func TestSameOriginGroup(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g, err := identitygin.SameOriginGroup(r.Group("/api"), "/auth", identitygin.SameOriginConfig{})
	if err != nil {
		t.Fatal(err)
	}
	g.POST("/refresh", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	if w := do(
		t,
		r,
		http.MethodPost,
		"/api/auth/refresh",
		map[string]string{"Sec-Fetch-Site": "cross-site"},
	); w.Code != http.StatusForbidden {
		t.Errorf("cross-site refresh: %d, want 403", w.Code)
	}
	if w := do(
		t,
		r,
		http.MethodPost,
		"/api/auth/refresh",
		map[string]string{"Sec-Fetch-Site": "same-origin"},
	); w.Code != http.StatusNoContent {
		t.Errorf("same-origin refresh: %d, want 204", w.Code)
	}
	bad := identitygin.SameOriginConfig{AllowedOrigins: []string{"*"}}
	if _, err := identitygin.SameOriginGroup(
		r.Group("/x"),
		"/y",
		bad,
	); !errors.Is(
		err,
		identitygin.ErrSameOriginConfig,
	) {
		t.Errorf("bad config: %v", err)
	}
}

func TestRejectImpersonation(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	// A stand-in for RequireAuth that stores the claims under the same key.
	r.Use(func(c *gin.Context) {
		if actor := c.GetHeader("X-Test-Actor"); actor != "" || c.GetHeader("X-Test-Auth") != "" {
			identitygin.RequireAuth(&claimsAuth{actor: actor}, identitygin.WithBearerSession())(c)
		}
	})
	r.POST("/password", identitygin.RejectImpersonation(), func(c *gin.Context) { c.Status(http.StatusNoContent) })

	hdr := func(actor string) map[string]string {
		return map[string]string{"Authorization": "Bearer a.b.c", "X-Test-Auth": "1", "X-Test-Actor": actor}
	}
	if w := do(t, r, http.MethodPost, "/password", hdr("")); w.Code != http.StatusNoContent {
		t.Errorf("ordinary session: %d, want 204", w.Code)
	}
	if w := do(t, r, http.MethodPost, "/password", hdr("admin-1")); w.Code != http.StatusForbidden {
		t.Errorf("impersonation token: %d, want 403", w.Code)
	}
	if w := do(t, r, http.MethodPost, "/password", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no RequireAuth: %d, want 401", w.Code)
	}
}

func (a *claimsAuth) ValidateAccessToken(context.Context, string) (identityauth.Claims, error) {
	return identityauth.Claims{UserID: "u", Actor: a.actor}, nil
}

func (a *claimsAuth) AuthenticatePAT(context.Context, string) (identityauth.Claims, error) {
	return identityauth.Claims{}, identityauth.ErrTokenInvalid
}

// TestAbortError_ALockoutUsesTheWindowItCarries keeps the Retry-After exact when
// identity says how much of the attempt window is left: the error's own value
// wins over the configured fallback.
func TestAbortError_ALockoutUsesTheWindowItCarries(t *testing.T) {
	t.Parallel()

	quiet := identitygin.WithLogger(slog.New(slog.DiscardHandler))
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/x", func(c *gin.Context) {
		identitygin.AbortError(
			c,
			&identityauth.LockedOutError{Wait: 42 * time.Second},
			quiet,
			identitygin.WithRetryAfter(time.Hour),
			identitygin.WithProblem(),
		)
	})

	w := do(t, r, http.MethodGet, "/x", nil)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", w.Code)
	}
	if ra := w.Header().Get("Retry-After"); ra != "42" {
		t.Fatalf("Retry-After = %q, want 42", ra)
	}
}
