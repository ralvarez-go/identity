package identitytest_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.ralva.dev/identity/v3/identitytest"
	"go.ralva.dev/identity/v3/oauth"
)

func TestNewOAuthServer_EndToEndPKCEAndRefreshRotation(t *testing.T) {
	t.Parallel()

	srv := identitytest.NewOAuthServer(t)
	srv.Apps["app-1"] = oauth.Application{ID: "app-1", Code: "notes", Name: "Notes", PoolID: "pool-1"}
	srv.Users.Add("alice@example.com", "user-1", "password-123", "123456")

	ctx := t.Context()
	const resourceURI = "https://notes.example.test/mcp"
	const redirectURI = "https://client.example.test/cb"

	if err := srv.Service.UpsertResource(ctx, oauth.Resource{
		URI:           resourceURI,
		ApplicationID: "app-1",
		AllowedScopes: []string{oauth.ScopeMCPRead, oauth.ScopeOfflineAccess},
		CIMDEnabled:   true,
	}); err != nil {
		t.Fatalf("UpsertResource: %v", err)
	}
	secret, err := srv.Service.UpsertClient(ctx, oauth.Client{
		ID:               "client-1",
		ApplicationID:    "app-1",
		Name:             "Test Host",
		RedirectURIs:     []string{redirectURI},
		AllowedResources: []string{resourceURI},
		AllowedScopes:    []string{oauth.ScopeMCPRead, oauth.ScopeOfflineAccess},
	}, true)
	if err != nil {
		t.Fatalf("UpsertClient: %v", err)
	}

	httpSrv := httptest.NewServer(srv.Handler())
	defer httpSrv.Close()

	// Discovery metadata & JWKS are served cleanly over HTTP.
	metaReq, err := http.NewRequestWithContext(
		ctx, http.MethodGet, httpSrv.URL+oauth.PathAuthorizationServerMetadata, http.NoBody,
	)
	if err != nil {
		t.Fatalf("NewRequest metadata: %v", err)
	}
	metaResp, err := httpSrv.Client().Do(metaReq)
	if err != nil {
		t.Fatalf("GET metadata: %v", err)
	}
	_ = metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusOK {
		t.Fatalf("metadata status = %d, want 200", metaResp.StatusCode)
	}

	// PKCE authorize -> 2FA -> consent -> code.
	verifier := "example-pkce-verifier-01234567890123456789012345"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authz, err := srv.Service.ValidateAuthorize(ctx, oauth.AuthorizeRequest{
		ResponseType:        oauth.ResponseTypeCode,
		ClientID:            "client-1",
		RedirectURI:         redirectURI,
		Scope:               oauth.ScopeMCPRead + " " + oauth.ScopeOfflineAccess,
		State:               "s1",
		CodeChallenge:       challenge,
		CodeChallengeMethod: oauth.CodeChallengeS256,
		Resource:            resourceURI,
	})
	if err != nil {
		t.Fatalf("ValidateAuthorize: %v", err)
	}
	step1, err := srv.Service.AuthenticateAndCheckConsent(
		ctx, authz, "alice@example.com", "password-123", "", "", "127.0.0.1",
	)
	if err != nil || !step1.NeedsTwoFA {
		t.Fatalf("step 1 = %+v, %v; want NeedsTwoFA", step1, err)
	}
	step2, err := srv.Service.AuthenticateAndCheckConsent(ctx, authz, "", "", step1.PreAuthToken, "123456", "127.0.0.1")
	if err != nil || !step2.NeedsConsent {
		t.Fatalf("step 2 = %+v, %v; want NeedsConsent", step2, err)
	}
	redir, err := srv.Service.ApproveAndIssueCode(ctx, authz, step2.UserID, step2.AuthTime, true)
	if err != nil {
		t.Fatalf("ApproveAndIssueCode: %v", err)
	}
	parsedRedir, err := url.Parse(redir)
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	code := parsedRedir.Query().Get("code")

	// Exchange authorization code over HTTP /oauth/token.
	form := url.Values{
		"grant_type":    {oauth.GrantAuthorizationCode},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"resource":      {resourceURI},
	}
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, httpSrv.URL+oauth.PathToken, strings.NewReader(form.Encode()),
	)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("client-1", secret)
	tokResp, err := httpSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /oauth/token: %v", err)
	}
	var tok oauth.TokenResult
	if err := json.NewDecoder(tokResp.Body).Decode(&tok); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || tok.AccessToken == "" || tok.RefreshToken == "" {
		t.Fatalf("token response (%d) = %+v", tokResp.StatusCode, tok)
	}

	// Access token validates against the server's Verifier for both appCode and resource.
	verifierJWT, err := srv.Verifier("notes")
	if err != nil {
		t.Fatalf("Verifier: %v", err)
	}
	claims, err := verifierJWT.ValidateAccess(ctx, tok.AccessToken)
	if err != nil || claims.UserID != "user-1" {
		t.Fatalf("ValidateAccess = %+v, %v", claims, err)
	}

	// Refresh rotation over HTTP /oauth/token.
	refForm := url.Values{
		"grant_type":    {oauth.GrantRefreshToken},
		"refresh_token": {tok.RefreshToken},
		"resource":      {resourceURI},
	}
	refReq, err := http.NewRequestWithContext(
		ctx, http.MethodPost, httpSrv.URL+oauth.PathToken, strings.NewReader(refForm.Encode()),
	)
	if err != nil {
		t.Fatalf("NewRequest refresh: %v", err)
	}
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refReq.SetBasicAuth("client-1", secret)
	refResp, err := httpSrv.Client().Do(refReq)
	if err != nil {
		t.Fatalf("POST refresh: %v", err)
	}
	var rotated oauth.TokenResult
	_ = json.NewDecoder(refResp.Body).Decode(&rotated)
	_ = refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK || rotated.RefreshToken == "" || rotated.RefreshToken == tok.RefreshToken {
		t.Fatalf("refresh response (%d) = %+v", refResp.StatusCode, rotated)
	}
}
