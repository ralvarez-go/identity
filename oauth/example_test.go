package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"time"

	"go.ralva.dev/identity/v3/auth/jwt"
	identitymigrate "go.ralva.dev/identity/v3/migrate"
	"go.ralva.dev/identity/v3/oauth"
	"go.ralva.dev/identity/v3/oauth/cimd"
	"go.ralva.dev/identity/v3/oauth/memory"
	oauthmigrations "go.ralva.dev/identity/v3/oauth/migrations"
)

// ExampleNewService shows how a consumer wires the oauth slice: the optional
// migration slice, the in-memory store (or oauth/postgres in production), CIMD
// client resolution, PKCE code exchange, and rotating refresh tokens.
func ExampleNewService() {
	// 1. Register oauth's optional migration slice alongside core identity migrations
	// when deploying against Postgres (creates identity_oauth_schema_version).
	_ = identitymigrate.Slice{
		Name: "oauth",
		FS:   oauthmigrations.FS,
	}

	// 2. Build an EdDSA/ML-DSA signer and wire oauth.Service over memory.New().
	signer, err := jwt.GenerateSigner(jwt.AlgorithmEdDSA)
	if err != nil {
		panic(err)
	}
	svc, err := oauth.NewService(oauth.Config{
		Store: memory.New(),
		Apps: fakeApps{
			"app-1": {ID: "app-1", Code: "notes", Name: "Notes", PoolID: "pool-1"},
		},
		Users: fakeUsers{},
		Signer: testTokenSigner{
			signer: signer,
			issuer: "https://id.example.test",
			ttl:    15 * time.Minute,
		},
		CIMD:      cimd.New(cimd.Config{HTTPClient: &http.Client{Timeout: 5 * time.Second}}),
		Issuer:    "https://id.example.test",
		PublicURL: "https://id.example.test",
	})
	if err != nil {
		panic(err)
	}

	ctx := context.Background()
	if err := svc.UpsertResource(ctx, oauth.Resource{
		URI:           "https://notes.example.test/mcp",
		ApplicationID: "app-1",
		AllowedScopes: []string{oauth.ScopeMCPRead, oauth.ScopeOfflineAccess},
		CIMDEnabled:   true,
	}); err != nil {
		panic(err)
	}
	secret, err := svc.UpsertClient(ctx, oauth.Client{
		ID:               "notes-cli",
		ApplicationID:    "app-1",
		Name:             "Notes CLI",
		RedirectURIs:     []string{"http://127.0.0.1:8765/cb"},
		AllowedResources: []string{"https://notes.example.test/mcp"},
		AllowedScopes:    []string{oauth.ScopeMCPRead, oauth.ScopeOfflineAccess},
	}, true)
	if err != nil {
		panic(err)
	}

	verifier := "example-verifier-012345678901234567890123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authz, err := svc.ValidateAuthorize(ctx, oauth.AuthorizeRequest{
		ResponseType:        oauth.ResponseTypeCode,
		ClientID:            "notes-cli",
		RedirectURI:         "http://127.0.0.1:8765/cb",
		Scope:               oauth.ScopeMCPRead + " " + oauth.ScopeOfflineAccess,
		State:               "state-1",
		CodeChallenge:       challenge,
		CodeChallengeMethod: oauth.CodeChallengeS256,
		Resource:            "https://notes.example.test/mcp",
	})
	if err != nil {
		panic(err)
	}
	outcome, err := svc.AuthenticateAndCheckConsent(ctx, authz, "a@example.test", "pw", "", "", "127.0.0.1")
	if err != nil || !outcome.NeedsConsent {
		panic(fmt.Sprintf("unexpected outcome: %+v err=%v", outcome, err))
	}
	redir, err := svc.ApproveAndIssueCode(ctx, authz, outcome.UserID, outcome.AuthTime, true)
	if err != nil {
		panic(err)
	}
	_ = redir
	fmt.Printf("discovery=%s token_auth=%v\n", svc.Metadata("").TokenEndpoint, secret != "")
	// Output:
	// discovery=https://id.example.test/oauth/token token_auth=true
}
