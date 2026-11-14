package gin_test

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

type stubAccounts struct {
	err      error
	accounts []identity.LinkedAccount
	gotArgs  []string
}

func (s *stubAccounts) LinkedAccounts(_ context.Context, userID string) ([]identity.LinkedAccount, error) {
	s.gotArgs = []string{userID}

	return s.accounts, s.err
}

func (s *stubAccounts) UnlinkAccount(_ context.Context, claims identityauth.Claims, id string) error {
	s.gotArgs = []string{claims.UserID, id}

	return s.err
}

func accountsEngine(t *testing.T, s *stubAccounts) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/auth", identitygin.RequireAuth(&stubAuth{}))
	routes := identitygin.AccountRoutes{
		Accounts: s,
		Options:  []identitygin.Option{identitygin.WithLogger(slog.New(slog.DiscardHandler))},
	}
	if err := routes.Register(g); err != nil {
		t.Fatal(err)
	}

	return r
}

func TestAccountRoutes(t *testing.T) {
	t.Parallel()
	if err := (identitygin.AccountRoutes{}).Register(gin.New()); err == nil {
		t.Error("Register without a service succeeded")
	}
	hdr := map[string]string{"Cookie": "access_token=x"}

	used := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	s := &stubAccounts{accounts: []identity.LinkedAccount{
		{ID: "a1", Provider: "google", Email: "a@b.c", EmailVerified: true, LastUsedAt: &used},
		{ID: "a2", Provider: "github"},
	}}
	w := do(t, accountsEngine(t, s), http.MethodGet, "/auth/accounts", hdr)
	if w.Code != http.StatusOK || s.gotArgs[0] != "u" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list: %d %v", w.Code, s.gotArgs)
	}
	body := w.Body.String()
	for _, want := range []string{`"id":"a1"`, `"provider":"google"`, `"email_verified":true`, `"last_used_at"`} {
		if !strings.Contains(body, want) {
			t.Errorf("list body %s lacks %s", body, want)
		}
	}
	if strings.Count(body, "last_used_at") != 1 {
		t.Errorf("a never-used account should omit last_used_at: %s", body)
	}

	empty := do(t, accountsEngine(t, &stubAccounts{}), http.MethodGet, "/auth/accounts", hdr)
	if !strings.Contains(empty.Body.String(), `"accounts":[]`) {
		t.Errorf("empty list should be [], got %s", empty.Body)
	}

	s = &stubAccounts{}
	w = do(t, accountsEngine(t, s), http.MethodDelete, "/auth/accounts/a1", hdr)
	if w.Code != http.StatusNoContent || s.gotArgs[0] != "u" || s.gotArgs[1] != "a1" {
		t.Errorf("unlink: %d %v", w.Code, s.gotArgs)
	}

	for err, want := range map[error]int{
		identityauth.ErrLastSignInMethod: http.StatusConflict,
		identityauth.ErrAccountNotFound:  http.StatusNotFound,
		identityauth.ErrStaleSession:     http.StatusUnauthorized,
		identityauth.ErrUnsupported:      http.StatusInternalServerError,
	} {
		w := do(t, accountsEngine(t, &stubAccounts{err: err}), http.MethodDelete, "/auth/accounts/a1", hdr)
		if w.Code != want {
			t.Errorf("%v: %d, want %d", err, w.Code, want)
		}
	}
	if w := do(
		t,
		accountsEngine(t, &stubAccounts{}),
		http.MethodGet,
		"/auth/accounts",
		nil,
	); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", w.Code)
	}
}
