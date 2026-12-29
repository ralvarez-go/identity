package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/oauth"
	"go.ralva.dev/identity/v3/oauth/cimd"
	"go.ralva.dev/identity/v3/oauth/memory"
)

type accessTokenClaims struct {
	AuthTime *gojwt.NumericDate `json:"auth_time,omitempty"`
	Scope    string             `json:"scope,omitempty"`
	gojwt.RegisteredClaims
	UserID string `json:"uid"`
}

type fakeApps map[string]oauth.Application

type fakeUsers struct {
	err        error
	needsTwoFA bool
}

type testTokenSigner struct {
	signer jwt.Signer
	issuer string
	ttl    time.Duration
}

func (s testTokenSigner) SignAccess(
	userID, appCode, resource string, scopes []string, authTime time.Time,
) (string, time.Duration, error) {
	now := time.Now()
	aud := []string{}
	if appCode != "" {
		aud = append(aud, appCode)
	}
	if resource != "" && resource != appCode {
		aud = append(aud, resource)
	}
	registered := gojwt.RegisteredClaims{
		ID:        "token-1",
		Subject:   userID,
		Issuer:    s.issuer,
		Audience:  aud,
		IssuedAt:  gojwt.NewNumericDate(now),
		ExpiresAt: gojwt.NewNumericDate(now.Add(s.ttl)),
	}
	claims := accessTokenClaims{
		Scope:            strings.Join(scopes, " "),
		UserID:           userID,
		RegisteredClaims: registered,
	}
	if !authTime.IsZero() {
		claims.AuthTime = gojwt.NewNumericDate(authTime)
	}
	raw, err := s.signer.SignClaims(claims)
	if err != nil {
		return "", 0, fmt.Errorf("test signer: %w", err)
	}

	return raw, s.ttl, nil
}

func (f fakeApps) GetPlatform(_ context.Context, id string) (oauth.Application, error) {
	app, ok := f[id]
	if !ok {
		return oauth.Application{}, oauth.ErrNotFound
	}

	return app, nil
}

func (f fakeUsers) Authenticate(
	_ context.Context, _ oauth.Application, _, _, preAuth, totpCode, _ string,
) (oauth.AuthResult, error) {
	if f.err != nil {
		return oauth.AuthResult{}, f.err
	}
	if f.needsTwoFA && preAuth == "" {
		return oauth.AuthResult{NeedsTwoFA: true, PreAuthToken: "pre-1"}, nil
	}
	if preAuth != "" && totpCode != "123456" {
		return oauth.AuthResult{}, errors.New("bad code")
	}

	return oauth.AuthResult{
		UserID:   "user-1",
		AuthTime: time.Now().UTC().Truncate(time.Second),
	}, nil
}

func pkcePair(verifier string) (verifierOut, challenge string) {
	sum := sha256.Sum256([]byte(verifier))

	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func newTestService(
	t *testing.T, users oauth.UserAuthenticator, resolver oauth.ClientResolver,
) (*oauth.Service, jwt.Signer) {
	t.Helper()

	signer, err := jwt.GenerateSigner(jwt.AlgorithmEdDSA)
	require.NoError(t, err)

	tokSigner := testTokenSigner{signer: signer, issuer: "https://id.example.test", ttl: 15 * time.Minute}

	apps := fakeApps{
		"app-one": {
			ID:     "app-one",
			Code:   "app-one",
			Name:   "App One",
			PoolID: "pool-1",
		},
		"app-two": {
			ID:     "app-two",
			Code:   "app-two",
			Name:   "App Two",
			PoolID: "pool-1",
		},
	}

	svc, err := oauth.NewService(oauth.Config{
		Store:     memory.New(),
		Apps:      apps,
		Users:     users,
		Signer:    tokSigner,
		CIMD:      resolver,
		Issuer:    "https://id.example.test",
		PublicURL: "https://id.example.test",
	})
	require.NoError(t, err)

	require.NoError(t, svc.UpsertResource(t.Context(), oauth.Resource{
		URI:           "https://app-two.example.test/mcp",
		ApplicationID: "app-two",
		AllowedScopes: []string{"mcp", "mcp:read", "mcp:write", "offline_access"},
		CIMDEnabled:   true,
	}))

	return svc, signer
}

func TestPKCEAndConfidentialClientFlow(t *testing.T) {
	t.Parallel()

	svc, signer := newTestService(t, fakeUsers{needsTwoFA: true}, nil)
	ctx := t.Context()

	secret, err := svc.UpsertClient(ctx, oauth.Client{
		ID:               "gemini-app-two",
		ApplicationID:    "app-two",
		Name:             "Gemini App Two",
		RedirectURIs:     []string{"https://oauth-redirect.googleusercontent.com/r/123"},
		AllowedResources: []string{"https://app-two.example.test/mcp"},
		AllowedScopes:    []string{"mcp:read", "offline_access"},
	}, true)
	require.NoError(t, err)
	require.NotEmpty(t, secret)

	verifier, challenge := pkcePair("test-pkce-verifier-012345678901234567890123456789")

	// Rejects unregistered redirect URI.
	_, err = svc.ValidateAuthorize(ctx, oauth.AuthorizeRequest{
		ResponseType:        "code",
		ClientID:            "gemini-app-two",
		RedirectURI:         "https://evil.example/cb",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Resource:            "https://app-two.example.test/mcp",
	})
	require.Error(t, err)

	authz, err := svc.ValidateAuthorize(ctx, oauth.AuthorizeRequest{
		ResponseType:        "code",
		ClientID:            "gemini-app-two",
		RedirectURI:         "https://oauth-redirect.googleusercontent.com/r/123",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Resource:            "https://app-two.example.test/mcp",
		Scope:               "mcp:read offline_access",
		State:               "st-1",
	})
	require.NoError(t, err)

	// Step 1: password -> 2FA required.
	out, err := svc.AuthenticateAndCheckConsent(ctx, authz, "a@b.c", "pw", "", "", "1.2.3.4")
	require.NoError(t, err)
	require.True(t, out.NeedsTwoFA)

	// Step 2: 2FA -> consent required.
	out, err = svc.AuthenticateAndCheckConsent(ctx, authz, "", "", out.PreAuthToken, "123456", "1.2.3.4")
	require.NoError(t, err)
	require.True(t, out.NeedsConsent)

	// Step 3: approve -> code + RFC 9207 iss in redirect.
	redir, err := svc.ApproveAndIssueCode(ctx, authz, out.UserID, out.AuthTime, true)
	require.NoError(t, err)
	u, err := url.Parse(redir)
	require.NoError(t, err)
	require.Equal(t, "st-1", u.Query().Get("state"))
	require.Equal(t, "https://id.example.test", u.Query().Get("iss"))
	code := u.Query().Get("code")
	require.NotEmpty(t, code)

	// Rejects bad PKCE verifier without letting code be reused later.
	_, err = svc.ExchangeCode(
		ctx, "gemini-app-two", secret, code, authz.RedirectURI,
		"wrong-verifier-012345678901234567890123456789012", authz.Resource,
	)
	require.Error(t, err)

	// Re-issue a fresh code and exchange properly.
	redir2, err := svc.ApproveAndIssueCode(ctx, authz, out.UserID, out.AuthTime, false)
	require.NoError(t, err)
	u2, _ := url.Parse(redir2)
	code2 := u2.Query().Get("code")

	tok, err := svc.ExchangeCode(ctx, "gemini-app-two", secret, code2, authz.RedirectURI, verifier, authz.Resource)
	require.NoError(t, err)
	require.NotEmpty(t, tok.AccessToken)
	require.NotEmpty(t, tok.RefreshToken)
	require.Equal(t, "mcp:read offline_access", tok.Scope)

	// Verify JWT against identity/v3 Verifier AND check aud contains both appCode and resource.
	v, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys:     jwt.NewStaticVerificationKeys(signer.VerificationKey()),
		Issuer:   "https://id.example.test",
		Audience: []string{"app-two"},
	})
	require.NoError(t, err)
	claims, err := v.ValidateAccess(ctx, tok.AccessToken)
	require.NoError(t, err)
	require.Equal(t, "user-1", claims.UserID)

	parsed, _, err := gojwt.NewParser().ParseUnverified(tok.AccessToken, &accessTokenClaims{})
	require.NoError(t, err)
	ac, ok := parsed.Claims.(*accessTokenClaims)
	require.True(t, ok)
	require.Equal(t, gojwt.ClaimStrings{"app-two", "https://app-two.example.test/mcp"}, ac.Audience)
	require.Equal(t, "mcp:read offline_access", ac.Scope)

	// Code replay fails.
	_, err = svc.ExchangeCode(ctx, "gemini-app-two", secret, code2, authz.RedirectURI, verifier, authz.Resource)
	require.Error(t, err)

	// Refresh rotation works; replaying old refresh token revokes the family.
	tok2, err := svc.ExchangeRefresh(ctx, "gemini-app-two", secret, tok.RefreshToken, authz.Resource, "")
	require.NoError(t, err)
	require.NotEqual(t, tok.RefreshToken, tok2.RefreshToken)

	_, err = svc.ExchangeRefresh(ctx, "gemini-app-two", secret, tok.RefreshToken, authz.Resource, "")
	require.Error(t, err, "reused refresh token must fail")
	_, err = svc.ExchangeRefresh(ctx, "gemini-app-two", secret, tok2.RefreshToken, authz.Resource, "")
	require.Error(t, err, "family must be revoked after reuse")

	// Second login skips consent because prior consent covered scopes.
	out2, err := svc.AuthenticateAndCheckConsent(ctx, authz, "", "", "pre", "123456", "1.2.3.4")
	require.NoError(t, err)
	require.False(t, out2.NeedsConsent)
	require.NotEmpty(t, out2.RedirectURL)
}

func TestCIMDResolutionAndSSRF(t *testing.T) {
	t.Parallel()

	// Default SSRF-hardened CIMD fetcher rejects loopback httptest URLs.
	defaultFetcher := cimd.New(cimd.Config{})
	require.False(t, oauth.IsCIMDClientID("http://example.com/client.json"))
	_, err := defaultFetcher.Fetch(t.Context(), "https://127.0.0.1/client.json")
	require.Error(t, err)

	// With a test HTTP client, CIMD resolves a valid document and enforces client_id match.
	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/client.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":                  srvURL + "/client.json",
				"client_name":                "Test MCP Host",
				"redirect_uris":              []string{"http://127.0.0.1:9999/cb"},
				"token_endpoint_auth_method": "none",
				"scope":                      "mcp:read",
			})
		case "/mismatch.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":     "https://other.example/client.json",
				"redirect_uris": []string{"http://127.0.0.1:9999/cb"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	fetcher := cimd.New(cimd.Config{HTTPClient: srv.Client()})
	svc, _ := newTestService(t, fakeUsers{}, fetcher)

	clientID := srvURL + "/client.json"
	verifier, challenge := pkcePair("cimd-pkce-verifier-012345678901234567890123456789")
	authz, err := svc.ValidateAuthorize(t.Context(), oauth.AuthorizeRequest{
		ResponseType:        "code",
		ClientID:            clientID,
		RedirectURI:         "http://127.0.0.1:9999/cb",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Resource:            "https://app-two.example.test/mcp",
	})
	require.NoError(t, err)
	require.True(t, authz.Client.IsCIMD)
	require.Equal(t, []string{"mcp:read"}, authz.Scopes)

	redir, err := svc.ApproveAndIssueCode(t.Context(), authz, "user-1", time.Now().UTC(), true)
	require.NoError(t, err)
	u, _ := url.Parse(redir)
	tok, err := svc.ExchangeCode(
		t.Context(), clientID, "", u.Query().Get("code"), authz.RedirectURI, verifier, authz.Resource,
	)
	require.NoError(t, err)
	require.NotEmpty(t, tok.AccessToken)

	_, err = fetcher.Fetch(t.Context(), srvURL+"/mismatch.json")
	require.Error(t, err)
}
