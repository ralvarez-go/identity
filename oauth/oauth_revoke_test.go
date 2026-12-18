package oauth_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/oauth"
)

func TestPublicClientAPIRevocationFlow(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	svc, _ := newTestService(t, fakeUsers{}, nil)

	meta := svc.Metadata("")
	require.Equal(t, "https://id.ralva.app/oauth/revoke", meta.RevocationEndpoint)

	require.NoError(t, svc.UpsertResource(ctx, oauth.Resource{
		URI:           "https://fi.ralva.app",
		ApplicationID: "app-gym",
		AllowedScopes: []string{oauth.ScopeAPI, oauth.ScopeOfflineAccess},
		CIMDEnabled:   false,
	}))
	secret, err := svc.UpsertClient(ctx, oauth.Client{
		ID:               "ralvafi-android",
		ApplicationID:    "app-gym",
		Name:             "RalvaFi Android",
		RedirectURIs:     []string{"app.ralva.fi://oauth/callback", "https://fi.ralva.app/oauth/callback"},
		AllowedResources: []string{"https://fi.ralva.app"},
		AllowedScopes:    []string{oauth.ScopeAPI, oauth.ScopeOfflineAccess},
	}, false)
	require.NoError(t, err)
	require.Empty(t, secret)

	_, err = svc.UpsertClient(ctx, oauth.Client{
		ID:               "other-client",
		ApplicationID:    "app-gym",
		Name:             "Other",
		RedirectURIs:     []string{"https://other.example/cb"},
		AllowedResources: []string{"https://fi.ralva.app"},
		AllowedScopes:    []string{oauth.ScopeAPI, oauth.ScopeOfflineAccess},
	}, false)
	require.NoError(t, err)

	verifier, challenge := pkcePair("android-pkce-verifier-012345678901234567890123")
	authz, err := svc.ValidateAuthorize(ctx, oauth.AuthorizeRequest{
		ResponseType:        oauth.ResponseTypeCode,
		ClientID:            "ralvafi-android",
		RedirectURI:         "app.ralva.fi://oauth/callback",
		Scope:               oauth.ScopeAPI + " " + oauth.ScopeOfflineAccess,
		State:               "st-android",
		CodeChallenge:       challenge,
		CodeChallengeMethod: oauth.CodeChallengeS256,
		Resource:            "https://fi.ralva.app",
	})
	require.NoError(t, err)

	redir, err := svc.ApproveAndIssueCode(ctx, authz, "user-1", time.Now().UTC(), true)
	require.NoError(t, err)
	code := parseQueryParam(t, redir, "code")

	tok, err := svc.ExchangeCode(ctx, "ralvafi-android", "", code, authz.RedirectURI, verifier, authz.Resource)
	require.NoError(t, err)
	require.Equal(t, "api offline_access", tok.Scope)

	// Cross-client revoke is a no-op and leaves the owning client's token valid.
	require.NoError(t, svc.Revoke(ctx, "other-client", "", tok.RefreshToken))
	tok2, err := svc.ExchangeRefresh(ctx, "ralvafi-android", "", tok.RefreshToken, authz.Resource, "")
	require.NoError(t, err)

	// Unknown and empty tokens succeed per RFC 7009.
	require.NoError(t, svc.Revoke(ctx, "ralvafi-android", "", "unknown-token"))
	require.NoError(t, svc.Revoke(ctx, "ralvafi-android", "", ""))

	// Public client sending a secret is rejected.
	err = svc.Revoke(ctx, "ralvafi-android", "not-allowed", tok2.RefreshToken)
	require.Error(t, err)
	var oerr *oauth.Error
	require.ErrorAs(t, err, &oerr)
	require.Equal(t, oauth.ErrorCodeInvalidClient, oerr.Code)

	// Owning client revokes the family; subsequent refresh fails.
	require.NoError(t, svc.Revoke(ctx, "ralvafi-android", "", tok2.RefreshToken))
	_, err = svc.ExchangeRefresh(ctx, "ralvafi-android", "", tok2.RefreshToken, authz.Resource, "")
	require.Error(t, err)
}

func parseQueryParam(t *testing.T, rawURL, key string) string {
	t.Helper()

	parsed, err := url.Parse(rawURL)
	require.NoError(t, err)

	return parsed.Query().Get(key)
}
