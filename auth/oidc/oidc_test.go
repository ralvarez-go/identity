package oidc_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/auth/oidc"
)

const (
	clientID     = "client-1"
	clientSecret = "secret-1"
	redirectURI  = "https://app.example.com/auth/callback/fake"
	keyID        = "key-1"
)

// grant is what the fake provider issues for one authorization code.
type grant struct {
	claims    map[string]any
	challenge string
}

// fakeProvider is an OpenID Connect provider over httptest: discovery, a JWKS,
// and a token endpoint that checks the PKCE verifier and the client secret.
type fakeProvider struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	grants map[string]grant
	mu     sync.Mutex
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeProvider{key: key, grants: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                f.server.URL,
			"authorization_endpoint":                f.server.URL + "/authorize",
			"token_endpoint":                        f.server.URL + "/token",
			"jwks_uri":                              f.server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": keyID, "use": "sig", "alg": "RS256",
			"n": b64(key.N.Bytes()),
			"e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", f.token)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)

	return f
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// token is the token endpoint.
func (f *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	f.mu.Lock()
	g, ok := f.grants[r.PostForm.Get("code")]
	delete(f.grants, r.PostForm.Get("code"))
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case id != clientID || secret != clientSecret:
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
	case !ok:
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	case r.PostForm.Get("redirect_uri") != redirectURI || b64(sum[:]) != g.challenge:
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	default:
		writeJSON(w, map[string]any{
			"access_token": "access-1", "refresh_token": "refresh-1", "token_type": "Bearer",
			"expires_in": 3600, "id_token": f.sign(g.claims),
		})
	}
}

// sign returns a compact RS256 JWT over claims.
func (f *fakeProvider) sign(claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": keyID})
	payload, _ := json.Marshal(claims)
	signing := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}

	return signing + "." + b64(sig)
}

// issue registers a code and returns the claims it will carry, which a test
// may adjust before the exchange.
func (f *fakeProvider) issue(code, nonce, verifier string, mutate func(map[string]any)) {
	sum := sha256.Sum256([]byte(verifier))
	claims := map[string]any{
		"iss": f.server.URL, "aud": clientID, "sub": "subject-1", "nonce": nonce,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"email": "ada@example.com", "email_verified": true, "name": "Ada",
	}
	if mutate != nil {
		mutate(claims)
	}
	f.mu.Lock()
	f.grants[code] = grant{claims: claims, challenge: b64(sum[:])}
	f.mu.Unlock()
}

func newProvider(t *testing.T, f *fakeProvider) *oidc.Provider {
	t.Helper()
	p, err := oidc.New(context.Background(), oidc.Config{
		ID: "fake", Issuer: f.server.URL, ClientID: clientID, ClientSecret: clientSecret,
	})
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func TestProvider_AuthCodeURLCarriesTheFlowParameters(t *testing.T) {
	t.Parallel()
	f := newFakeProvider(t)
	p := newProvider(t, f)

	raw := p.AuthCodeURL("state-1", "nonce-1", "challenge-1", redirectURI)
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{
		"state": "state-1", "nonce": "nonce-1", "code_challenge": "challenge-1",
		"code_challenge_method": "S256", "redirect_uri": redirectURI, "client_id": clientID,
		"response_type": "code",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if !strings.HasPrefix(raw, f.server.URL+"/authorize?") || !strings.Contains(q.Get("scope"), "openid") {
		t.Errorf("url = %s", raw)
	}
	if p.ID() != "fake" {
		t.Errorf("ID = %q", p.ID())
	}
}

func TestProvider_ExchangeReturnsTheVerifiedIdentity(t *testing.T) {
	t.Parallel()
	f := newFakeProvider(t)
	p := newProvider(t, f)
	f.issue("code-1", "nonce-1", "verifier-1", nil)

	got, err := p.Exchange(context.Background(), "code-1", "verifier-1", redirectURI, "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "subject-1" || got.Email != "ada@example.com" || !got.EmailVerified || got.Name != "Ada" {
		t.Errorf("identity = %+v", got)
	}
	if got.Tokens.AccessToken != "access-1" || got.Tokens.RefreshToken != "refresh-1" || got.Tokens.IDToken == "" {
		t.Errorf("tokens = %+v", got.Tokens)
	}
}

func TestProvider_ExchangeAcceptsAStringEmailVerified(t *testing.T) {
	t.Parallel()
	f := newFakeProvider(t)
	p := newProvider(t, f)
	f.issue("code-1", "n", "v", func(c map[string]any) { c["email_verified"] = "true" })

	got, err := p.Exchange(context.Background(), "code-1", "v", redirectURI, "n")
	if err != nil || !got.EmailVerified {
		t.Fatalf("= %+v, %v; want a verified email read from the string", got, err)
	}
}

func TestProvider_ExchangeRejectsWhatDoesNotValidate(t *testing.T) {
	t.Parallel()
	f := newFakeProvider(t)
	p := newProvider(t, f)
	ctx := context.Background()

	expired := func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }
	cases := map[string]struct {
		want     error
		mutate   func(map[string]any)
		code     string
		verifier string
		nonce    string
	}{
		"wrong nonce":    {want: oidc.ErrNonceMismatch, code: "c", verifier: "v", nonce: "other-nonce"},
		"empty nonce":    {want: oidc.ErrNonceMismatch, code: "c", verifier: "v", nonce: ""},
		"wrong verifier": {code: "c", verifier: "other-verifier", nonce: "n"},
		"unknown code":   {code: "not-issued", verifier: "v", nonce: "n"},
		"wrong audience": {
			mutate:   func(c map[string]any) { c["aud"] = "someone-else" },
			code:     "c",
			verifier: "v",
			nonce:    "n",
		},
		"wrong issuer": {
			mutate:   func(c map[string]any) { c["iss"] = "https://evil.example" },
			code:     "c",
			verifier: "v",
			nonce:    "n",
		},
		"expired": {mutate: expired, code: "c", verifier: "v", nonce: "n"},
		"missing subject": {
			want:     oidc.ErrNoSubject,
			mutate:   func(c map[string]any) { delete(c, "sub") },
			code:     "c",
			verifier: "v",
			nonce:    "n",
		},
	}
	for name, tc := range cases {
		f.issue("c", "n", "v", tc.mutate)
		got, err := p.Exchange(ctx, tc.code, tc.verifier, redirectURI, tc.nonce)
		if err == nil || got.Subject != "" {
			t.Errorf("%s: accepted: %+v, %v", name, got, err)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}

	// A wrong redirect URI is refused by the token endpoint.
	f.issue("c", "n", "v", nil)
	if _, err := p.Exchange(ctx, "c", "v", "https://evil.example/cb", "n"); err == nil {
		t.Error("a different redirect URI was accepted")
	}
}

func TestProvider_ExchangeRejectsATokenSignedByAnotherKey(t *testing.T) {
	t.Parallel()
	f := newFakeProvider(t)
	p := newProvider(t, f)
	f.issue("c", "n", "v", nil)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.key = other // tokens are now signed by a key the JWKS does not serve

	if _, err = p.Exchange(context.Background(), "c", "v", redirectURI, "n"); err == nil {
		t.Error("an ID token signed by a key outside the provider's key set was accepted")
	}
}

func TestNew_Validates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, cfg := range map[string]oidc.Config{
		"no id":     {Issuer: "https://x.example", ClientID: "c"},
		"no issuer": {ID: "x", ClientID: "c"},
		"no client": {ID: "x", Issuer: "https://x.example"},
	} {
		if _, err := oidc.New(ctx, cfg); !errors.Is(err, oidc.ErrConfig) {
			t.Errorf("%s: err = %v, want ErrConfig", name, err)
		}
	}
	// An issuer with no discovery document fails at construction.
	dead := httptest.NewServer(http.NotFoundHandler())
	defer dead.Close()
	if _, err := oidc.New(ctx, oidc.Config{ID: "x", Issuer: dead.URL, ClientID: "c"}); err == nil {
		t.Error("an issuer with no discovery document was accepted")
	}
}
