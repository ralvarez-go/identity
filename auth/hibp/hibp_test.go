package hibp_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/hibp"
)

var _ auth.PasswordPolicy = (*hibp.Checker)(nil)

// server answers the range endpoint from a corpus of password -> count and
// records every request it gets.
type server struct {
	*httptest.Server
	paths   []string
	headers []http.Header
	mu      sync.Mutex
}

func digest(plain string) (prefix, suffix string) {
	sum := sha1.Sum([]byte(plain))
	d := strings.ToUpper(hex.EncodeToString(sum[:]))

	return d[:5], d[5:]
}

func newServer(t *testing.T, corpus map[string]int) *server {
	t.Helper()
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.URL.Path)
		s.headers = append(s.headers, r.Header.Clone())
		s.mu.Unlock()
		prefix := strings.TrimPrefix(r.URL.Path, "/range/")
		var b strings.Builder
		for plain, n := range corpus {
			p, suffix := digest(plain)
			if p == prefix {
				b.WriteString(suffix + ":" + strconv.Itoa(n) + "\r\n")
			}
		}
		b.WriteString("0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n") // padding
		_, _ = w.Write([]byte(b.String()))
	}))
	t.Cleanup(s.Close)

	return s
}

func checker(t *testing.T, base string, mut func(*hibp.Config)) *hibp.Checker {
	t.Helper()
	cfg := hibp.Config{BaseURL: base + "/range/", Logger: slog.New(slog.DiscardHandler)}
	if mut != nil {
		mut(&cfg)
	}
	c, err := hibp.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

func TestChecker_RefusesABreachedPassword(t *testing.T) {
	t.Parallel()
	srv := newServer(t, map[string]int{"hunter2": 17000, "rare-one": 2})
	c := checker(t, srv.URL, nil)
	ctx := context.Background()

	if err := c.CheckPassword(ctx, "hunter2"); !errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("breached: %v, want ErrPasswordBreached", err)
	}
	if err := c.CheckPassword(ctx, "correct horse battery staple 9!"); err != nil {
		t.Errorf("unknown password: %v, want nil", err)
	}

	// MinCount: a password seen twice passes a threshold of 3.
	strict := checker(t, srv.URL, func(c *hibp.Config) { c.MinCount = 3 })
	if err := strict.CheckPassword(ctx, "rare-one"); err != nil {
		t.Errorf("below MinCount: %v, want nil", err)
	}
	if err := strict.CheckPassword(ctx, "hunter2"); !errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("above MinCount: %v", err)
	}
}

func TestChecker_NeverSendsThePasswordOrItsFullHash(t *testing.T) {
	t.Parallel()
	srv := newServer(t, nil)
	c := checker(t, srv.URL, nil)
	if err := c.CheckPassword(context.Background(), "s3cret-value"); err != nil {
		t.Fatal(err)
	}
	prefix, suffix := digest("s3cret-value")
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.paths) != 1 || srv.paths[0] != "/range/"+prefix {
		t.Fatalf("paths = %v, want only the 5-character prefix %s", srv.paths, prefix)
	}
	if strings.Contains(srv.paths[0], suffix[:8]) || strings.Contains(srv.paths[0], "s3cret") {
		t.Errorf("the path leaks more than the prefix: %q", srv.paths[0])
	}
	if srv.headers[0].Get("Add-Padding") != "true" {
		t.Errorf("Add-Padding = %q, want true", srv.headers[0].Get("Add-Padding"))
	}
}

func TestChecker_PaddingEntriesAreNotMatches(t *testing.T) {
	t.Parallel()
	_, suffix := digest("pad-me")
	prefix, _ := digest("pad-me")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, prefix) {
			_, _ = w.Write([]byte(suffix + ":0\r\n")) // a padded entry for the very hash asked about
		}
	}))
	t.Cleanup(srv.Close)
	if err := checker(t, srv.URL, nil).CheckPassword(context.Background(), "pad-me"); err != nil {
		t.Errorf("a zero-count padding line must not refuse the password: %v", err)
	}
}

func TestChecker_AnUnreachableAPI(t *testing.T) {
	t.Parallel()
	failing := map[string]http.HandlerFunc{
		"500":     func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) },
		"429":     func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "slow down", http.StatusTooManyRequests) },
		"garbage": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not a range")) },
		"slow": func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
		},
	}
	for name, h := range failing {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		timeout := func(c *hibp.Config) { c.Client = &http.Client{Timeout: 50 * time.Millisecond} }

		// Fail open: the password gets through (the garbage body has no match).
		if err := checker(t, srv.URL, timeout).CheckPassword(context.Background(), "whatever-pw"); err != nil {
			t.Errorf("%s fail-open: %v, want nil", name, err)
		}
		if name == "garbage" {
			continue // a 200 with no match is a clean answer, not an outage
		}
		closed := checker(t, srv.URL, func(c *hibp.Config) { timeout(c); c.FailClosed = true })
		if err := closed.CheckPassword(context.Background(), "whatever-pw"); !errors.Is(err, auth.ErrUnavailable) {
			t.Errorf("%s fail-closed: %v, want ErrUnavailable", name, err)
		}
	}

	// A canceled context is an outage too, not a refusal.
	srv := newServer(t, map[string]int{"hunter2": 5})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checker(t, srv.URL, nil).CheckPassword(ctx, "hunter2"); err != nil {
		t.Errorf("canceled, fail-open: %v, want nil", err)
	}
}

func TestNew_ValidatesTheConfig(t *testing.T) {
	t.Parallel()
	for _, cfg := range []hibp.Config{
		{BaseURL: "ftp://x/range/"}, {BaseURL: "not a url"}, {BaseURL: "https://"}, {MinCount: -1},
	} {
		if _, err := hibp.New(cfg); !errors.Is(err, hibp.ErrConfig) {
			t.Errorf("%+v: %v, want ErrConfig", cfg, err)
		}
	}
	if _, err := hibp.New(hibp.Config{}); err != nil {
		t.Errorf("zero config: %v", err)
	}
	// A base without the trailing slash still reaches /range/<prefix>.
	srv := newServer(t, map[string]int{"hunter2": 1})
	c, err := hibp.New(hibp.Config{BaseURL: srv.URL + "/range"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckPassword(context.Background(), "hunter2"); !errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("no trailing slash: %v", err)
	}
}

// TestChecker_LiveAPI asks the public Pwned Passwords API once. It is skipped
// unless HIBP_LIVE=1, so the normal suite stays offline and deterministic.
func TestChecker_LiveAPI(t *testing.T) {
	t.Parallel()
	if os.Getenv("HIBP_LIVE") == "" {
		t.Skip("set HIBP_LIVE=1 to query the public Pwned Passwords API")
	}
	ctx := context.Background()
	checker, err := hibp.New(hibp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	// "password" is in the corpus; only its five-character prefix is sent.
	if err := checker.CheckPassword(ctx, "password"); !errors.Is(err, auth.ErrPasswordBreached) {
		t.Errorf("CheckPassword(password) = %v, want ErrPasswordBreached", err)
	}
	// A random value is not expected in the corpus.
	random := "identity-live-check-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := checker.CheckPassword(ctx, random); err != nil {
		t.Errorf("CheckPassword(random) = %v, want nil", err)
	}
}
