package gin_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

const (
	cookieLimit = 4096
	secondPart  = identitygin.AccessCookieName + ".1"
	// firstRoom is what the first access cookie holds beside its name.
	firstRoom = cookieLimit - len(identitygin.AccessCookieName)
)

// recordingAuth accepts any cookie token and keeps what it was given.
type recordingAuth struct {
	token string
	fakeAuth
}

// tokenOf is a token of n bytes that differs along its length, so a part joined
// in the wrong order does not compare equal.
func tokenOf(n int) string {
	return strings.Repeat("abcdefg.", n/8+1)[:n]
}

func (r *recordingAuth) ValidateAccessToken(_ context.Context, raw string) (identityauth.Claims, error) {
	r.token = raw

	return identityauth.Claims{UserID: "u", Subject: "u"}, nil
}

// readBack sends the live cookies of set to k.AccessToken.
func readBack(t *testing.T, k identitygin.Cookies, set map[string]*http.Cookie) string {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	for _, ck := range set {
		if ck.MaxAge >= 0 {
			c.Request.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
		}
	}

	return k.AccessToken(c)
}

func TestCookies_AccessTokenSplit(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{AccessTTL: 900}

	for name, tt := range map[string]struct {
		size  int
		split bool
	}{
		"short":             {size: 600},
		"fills one cookie":  {size: firstRoom},
		"one byte over":     {size: firstRoom + 1, split: true},
		"ML-DSA-65 sized":   {size: 4929, split: true},
		"needs escaping":    {size: 600},
		"escaped and split": {size: 2000, split: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			token := tokenOf(tt.size)
			if name == "needs escaping" || name == "escaped and split" {
				token = strings.Repeat("/", tt.size)
			}

			set := cookiesFrom(t, func(c *gin.Context) { k.SetAccess(c, token, 900) })

			first, second := set[identitygin.AccessCookieName], set[secondPart]
			if first == nil || second == nil {
				t.Fatalf("cookies = %v, want both access parts written or expired", set)
			}
			if split := second.MaxAge >= 0; split != tt.split {
				t.Errorf("split = %v, want %v", split, tt.split)
			}
			for _, ck := range []*http.Cookie{first, second} {
				if size := len(ck.Name) + len(ck.Value); size > cookieLimit {
					t.Errorf("%s is %d bytes, over %d", ck.Name, size, cookieLimit)
				}
				if !ck.HttpOnly || !ck.Secure || ck.Path != "/" {
					t.Errorf("%s flags = httpOnly %v secure %v path %q", ck.Name, ck.HttpOnly, ck.Secure, ck.Path)
				}
			}
			if got := readBack(t, k, set); got != token {
				t.Errorf("read back %d bytes, want the %d written", len(got), len(token))
			}
		})
	}
}

func TestCookies_AccessTokenIgnoresStaleSecondPart(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{}

	got := readBack(t, k, map[string]*http.Cookie{
		identitygin.AccessCookieName: {Name: identitygin.AccessCookieName, Value: "short"},
		secondPart:                   {Name: secondPart, Value: "left-over"},
	})

	if got != "short" {
		t.Errorf("AccessToken = %q, want the one-part token alone", got)
	}
}

func TestCookies_TooLargeForTwoCookies(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{AccessTTL: 900, RefreshTTL: 900}
	token := tokenOf(2 * cookieLimit)

	if err := k.CheckAccessToken(token); !errors.Is(err, identitygin.ErrAccessTokenTooLarge) {
		t.Fatalf("CheckAccessToken = %v, want ErrAccessTokenTooLarge", err)
	}

	var recorded []*gin.Error
	set := cookiesFrom(t, func(c *gin.Context) {
		k.Set(c, identityauth.TokenPair{Access: token, Refresh: "R"})
		recorded = c.Errors
	})

	if len(recorded) != 1 || !errors.Is(recorded[0], identitygin.ErrAccessTokenTooLarge) {
		t.Errorf("context errors = %v, want ErrAccessTokenTooLarge", recorded)
	}
	for _, name := range []string{identitygin.AccessCookieName, secondPart} {
		if ck := set[name]; ck == nil || ck.MaxAge >= 0 || ck.Value != "" {
			t.Errorf("%s = %+v, want expired", name, ck)
		}
	}
}

func TestCookies_ClearExpiresBothAccessParts(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{HostPrefix: true}

	for name, clearFn := range map[string]func(*gin.Context){"Clear": k.Clear, "ClearAccess": k.ClearAccess} {
		set := cookiesFrom(t, clearFn)
		for _, cookie := range []string{k.AccessName(), k.AccessName() + ".1"} {
			if ck := set[cookie]; ck == nil || ck.MaxAge >= 0 {
				t.Errorf("%s: %s = %+v, want expired", name, cookie, ck)
			}
		}
	}
}

func TestRequireAuth_ReadsSplitCookie(t *testing.T) {
	t.Parallel()
	k := identitygin.Cookies{AccessTTL: 900}
	token := tokenOf(4929)
	set := cookiesFrom(t, func(c *gin.Context) { k.SetAccess(c, token, 900) })
	auth := &recordingAuth{}

	w, _, reached := serve(t, auth, func(r *http.Request) {
		for _, ck := range set {
			r.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
		}
	})

	if !reached || auth.token != token {
		t.Errorf("status %d, validated %d bytes, want the whole %d byte token", w.Code, len(auth.token), len(token))
	}
}
