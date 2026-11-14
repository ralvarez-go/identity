package gin_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

var (
	_ identitygin.MagicLinkSignIn = (*identity.Service)(nil)
	_ identitygin.EmailCodeSignIn = (*identity.Service)(nil)
)

type stubSignIn struct {
	err    error
	res    identityauth.Result
	gotArg []string
}

func (s *stubSignIn) RequestMagicLink(_ context.Context, e string) error {
	s.gotArg = []string{e}

	return s.err
}

func (s *stubSignIn) RequestEmailCode(_ context.Context, e string) error {
	s.gotArg = []string{e}

	return s.err
}

func (s *stubSignIn) FinishMagicLink(
	_ context.Context,
	token string,
	d identityauth.DeviceInfo,
) (identityauth.Result, error) {
	s.gotArg = []string{token, d.UserAgent}

	return s.res, s.err
}

func (s *stubSignIn) FinishEmailCode(
	_ context.Context,
	e, code string,
	_ identityauth.DeviceInfo,
) (identityauth.Result, error) {
	s.gotArg = []string{e, code}

	return s.res, s.err
}

func post(t *testing.T, r http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("User-Agent", "ua")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	return w
}

func signInEngine(t *testing.T, s *stubSignIn) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	routes := identitygin.EmailSignInRoutes{
		MagicLink: s,
		EmailCode: s,
		Cookies:   identitygin.Cookies{AccessTTL: 60, RefreshTTL: 600},
		Options:   []identitygin.Option{identitygin.WithLogger(slog.New(slog.DiscardHandler))},
	}
	if err := routes.Register(r.Group("/auth")); err != nil {
		t.Fatal(err)
	}

	return r
}

func TestEmailSignInRoutes_Register(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	g := gin.New().Group("/")
	noFlow := identitygin.EmailSignInRoutes{}
	if err := noFlow.Register(g); !errors.Is(err, identitygin.ErrRoutesConfig) {
		t.Errorf("no flow: %v", err)
	}
	bad := identitygin.EmailSignInRoutes{
		MagicLink: &stubSignIn{},
		Cookies:   identitygin.Cookies{HostPrefix: true, Insecure: true},
	}
	if err := bad.Register(g); !errors.Is(err, identitygin.ErrCookiesConfig) {
		t.Errorf("bad cookies: %v", err)
	}
}

func TestEmailSignInRoutes_OnlyChosenFlowsAreMounted(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	err := identitygin.EmailSignInRoutes{EmailCode: &stubSignIn{}}.Register(r.Group("/auth"))
	if err != nil {
		t.Fatal(err)
	}
	if w := post(t, r, "/auth/magic-link", `{"email":"a@b.c"}`); w.Code != http.StatusNotFound {
		t.Errorf("magic link mounted: %d", w.Code)
	}
	if w := post(t, r, "/auth/email-code", `{"email":"a@b.c"}`); w.Code != http.StatusAccepted {
		t.Errorf("email code: %d", w.Code)
	}
}

func TestEmailSignInRoutes_Requests(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/auth/magic-link", "/auth/email-code"} {
		s := &stubSignIn{}
		r := signInEngine(t, s)
		if w := post(t, r, path, `{"email":"a@b.c"}`); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
			t.Errorf("%s: %d %q", path, w.Code, w.Body)
		}
		if len(s.gotArg) != 1 || s.gotArg[0] != "a@b.c" {
			t.Errorf("%s: service got %v", path, s.gotArg)
		}
		for _, body := range []string{``, `{}`, `{"email":""}`, `{"email":"a@b.c","x":1}`, `[1]`, `{"email":` + strings.Repeat("1", 5000) + `}`} {
			if w := post(t, r, path, body); w.Code != http.StatusBadRequest {
				t.Errorf("%s %.20q: status %d, want 400", path, body, w.Code)
			}
		}
	}
	s := &stubSignIn{err: &identity.RateLimitedError{Flow: identity.FlowMagicLink, RetryAfter: 20 * time.Second}}
	w := post(t, signInEngine(t, s), "/auth/magic-link", `{"email":"a@b.c"}`)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "20" {
		t.Errorf("rate limited: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestEmailSignInRoutes_Verify(t *testing.T) {
	t.Parallel()
	pair := identityauth.TokenPair{Access: "acc", Refresh: "ref"}
	done := identityauth.Result{Pair: &pair, User: &identityauth.UserInfo{ID: "u1", Email: "a@b.c", Name: "A"}}
	for path, body := range map[string]string{
		"/auth/magic-link/verify": `{"token":"tok"}`,
		"/auth/email-code/verify": `{"email":"a@b.c","code":"123456"}`,
	} {
		s := &stubSignIn{res: done}
		w := post(t, signInEngine(t, s), path, body)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %v", path, w.Code, w.Header())
		}
		if strings.Contains(w.Body.String(), "acc") || !strings.Contains(w.Body.String(), `"id":"u1"`) {
			t.Errorf("%s: body %s", path, w.Body)
		}
		got := strings.Join(w.Header().Values("Set-Cookie"), "|")
		if !strings.Contains(got, "access_token=acc") || !strings.Contains(got, "refresh_token=ref") {
			t.Errorf("%s: cookies %q", path, got)
		}
		if path == "/auth/magic-link/verify" && s.gotArg[1] != "ua" {
			t.Errorf("device not captured: %v", s.gotArg)
		}
	}

	flagged := identityauth.Result{
		Pair: &pair,
		User: &identityauth.UserInfo{ID: "u2", Email: "a@b.c", Name: "A", MustChangePassword: true},
	}
	if w := post(
		t,
		signInEngine(t, &stubSignIn{res: flagged}),
		"/auth/magic-link/verify",
		`{"token":"tok"}`,
	); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"must_change_password":true`) {
		t.Errorf("flagged password: %d %s", w.Code, w.Body)
	}

	twoFA := &stubSignIn{res: identityauth.Result{NeedsTwoFA: true, PreAuthToken: "pre"}}
	w := post(t, signInEngine(t, twoFA), "/auth/magic-link/verify", `{"token":"tok"}`)
	if w.Code != http.StatusOK || len(w.Header().Values("Set-Cookie")) != 0 ||
		!strings.Contains(w.Body.String(), `"pre_auth_token":"pre"`) {
		t.Errorf("2fa: %d %v %s", w.Code, w.Header(), w.Body)
	}

	for err, want := range map[error]int{
		identityauth.ErrTokenInvalid: http.StatusUnauthorized,
		identityauth.ErrTokenUsed:    http.StatusUnauthorized,
		identityauth.ErrTokenExpired: http.StatusUnauthorized,
		identityauth.ErrLockedOut:    http.StatusTooManyRequests,
		identityauth.ErrUserInactive: http.StatusForbidden,
	} {
		w := post(t, signInEngine(t, &stubSignIn{err: err}), "/auth/email-code/verify", `{"email":"a@b.c","code":"1"}`)
		if w.Code != want || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%v: %d, want %d", err, w.Code, want)
		}
	}
	for _, body := range []string{`{}`, `{"email":"a@b.c"}`, `{"code":"1"}`} {
		if w := post(
			t,
			signInEngine(t, &stubSignIn{}),
			"/auth/email-code/verify",
			body,
		); w.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", body, w.Code)
		}
	}
	if w := post(
		t,
		signInEngine(t, &stubSignIn{res: identityauth.Result{}}),
		"/auth/magic-link/verify",
		`{"token":"t"}`,
	); w.Code != http.StatusInternalServerError {
		t.Errorf("no tokens: %d, want 500", w.Code)
	}
}
