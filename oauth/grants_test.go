package oauth_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/oauth"
	"go.ralva.dev/identity/v3/oauth/memory"
)

func TestListAndRevokeUserGrants(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	svc, _ := newTestService(t, fakeUsers{}, nil)
	_, err := svc.UpsertClient(ctx, oauth.Client{
		ID:               "android",
		ApplicationID:    "app-two",
		Name:             "App Two Android",
		RedirectURIs:     []string{"app-two://oauth/callback"},
		AllowedResources: []string{"https://app-two.example.test/mcp"},
		AllowedScopes:    []string{"mcp", "offline_access"},
	}, false)
	require.NoError(t, err)

	issue := func() oauth.TokenResult {
		t.Helper()
		verifier, challenge := pkcePair("grant-pkce-verifier-01234567890123456789012345")
		authz, err := svc.ValidateAuthorize(ctx, oauth.AuthorizeRequest{
			ResponseType:        oauth.ResponseTypeCode,
			ClientID:            "android",
			RedirectURI:         "app-two://oauth/callback",
			Scope:               "mcp offline_access",
			State:               "st",
			CodeChallenge:       challenge,
			CodeChallengeMethod: oauth.CodeChallengeS256,
			Resource:            "https://app-two.example.test/mcp",
		})
		require.NoError(t, err)
		redir, err := svc.ApproveAndIssueCode(ctx, authz, "user-1", time.Now().UTC(), true)
		require.NoError(t, err)
		code := parseQueryParam(t, redir, "code")
		res, err := svc.ExchangeCode(ctx, "android", "", code, authz.RedirectURI, verifier, authz.Resource,
			oauth.DeviceInfo{UserAgent: "Android 15", IP: "203.0.113.9"})
		require.NoError(t, err)

		return res
	}

	tok := issue()
	grants, err := svc.ListUserGrants(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, grants, 1)
	g := grants[0]
	require.NotEmpty(t, g.FamilyID)
	require.Equal(t, "android", g.ClientID)
	require.Equal(t, "App Two Android", g.ClientName)
	require.Equal(t, "app-two", g.ApplicationID)
	require.Equal(t, "app-two", g.ApplicationCode)
	require.Equal(t, "App Two", g.ApplicationName)
	require.Equal(t, "https://app-two.example.test/mcp", g.Resource)
	require.ElementsMatch(t, []string{"mcp", "offline_access"}, g.Scopes)
	require.Equal(t, "Android 15", g.UserAgent)
	require.Equal(t, "203.0.113.9", g.IP)
	require.False(t, g.CreatedAt.IsZero())
	require.False(t, g.LastUsedAt.IsZero())

	consents, err := svc.ListUserConsents(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, consents, 1)
	require.Equal(t, "android", consents[0].ClientID)
	require.Equal(t, "App Two Android", consents[0].ClientName)
	require.Equal(t, "App Two", consents[0].ApplicationName)
	require.ElementsMatch(t, []string{"mcp", "offline_access"}, consents[0].Scopes)

	other, err := svc.ListUserGrants(ctx, "user-2")
	require.NoError(t, err)
	require.Empty(t, other)

	// Revoking a grant from another user is not found and leaves it live.
	require.ErrorIs(t, svc.RevokeUserGrant(ctx, "user-2", g.FamilyID), oauth.ErrNotFound)
	require.ErrorIs(t, svc.RevokeUserGrant(ctx, "user-1", "no-such-family"), oauth.ErrNotFound)
	still, err := svc.ListUserGrants(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, still, 1)

	// Rotation keeps the family, creation time and updates the last-used device.
	rotated, err := svc.ExchangeRefresh(ctx, "android", "", tok.RefreshToken, "https://app-two.example.test/mcp", "",
		oauth.DeviceInfo{UserAgent: "Android 16", IP: "203.0.113.10"})
	require.NoError(t, err)
	rotatedGrants, err := svc.ListUserGrants(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, rotatedGrants, 1)
	require.Equal(t, g.FamilyID, rotatedGrants[0].FamilyID)
	require.True(t, g.CreatedAt.Equal(rotatedGrants[0].CreatedAt))
	require.Equal(t, "Android 16", rotatedGrants[0].UserAgent)
	require.Equal(t, "203.0.113.10", rotatedGrants[0].IP)

	// Revoking the family kills the refresh token and hides the grant.
	require.NoError(t, svc.RevokeUserGrant(ctx, "user-1", g.FamilyID))
	_, err = svc.ExchangeRefresh(ctx, "android", "", rotated.RefreshToken, "https://app-two.example.test/mcp", "")
	require.Error(t, err)
	gone, err := svc.ListUserGrants(ctx, "user-1")
	require.NoError(t, err)
	require.Empty(t, gone)
	require.ErrorIs(t, svc.RevokeUserGrant(ctx, "user-1", g.FamilyID), oauth.ErrNotFound)
	consents, err = svc.ListUserConsents(ctx, "user-1")
	require.NoError(t, err)
	require.Empty(t, consents, "revoking a grant forgets its consent")

	// Two families: revoking all ends every one of them.
	first := issue()
	second := issue()
	all, err := svc.ListUserGrants(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, all, 2)

	// Application-scoped operations used by the operator console.
	byApp, err := svc.ListGrantsByApplications(ctx, []string{"app-two"})
	require.NoError(t, err)
	require.Len(t, byApp, 2)
	require.Equal(t, "user-1", byApp[0].UserID)
	otherApp, err := svc.ListGrantsByApplications(ctx, []string{"app-other"})
	require.NoError(t, err)
	require.Empty(t, otherApp)
	_, err = svc.RevokeGrantInApplications(ctx, []string{"app-other"}, byApp[0].FamilyID)
	require.ErrorIs(t, err, oauth.ErrNotFound)
	userID, err := svc.RevokeGrantInApplications(ctx, []string{"app-two"}, byApp[0].FamilyID)
	require.NoError(t, err)
	require.Equal(t, "user-1", userID)
	consents, err = svc.ListUserConsents(ctx, "user-1")
	require.NoError(t, err)
	require.Empty(t, consents, "disconnecting a grant forgets its consent")
	revokedCount, err := svc.RevokeGrantsByApplications(ctx, []string{"app-two"})
	require.NoError(t, err)
	require.Equal(t, 1, revokedCount)

	require.NoError(t, svc.RevokeAllUserGrants(ctx, "user-1"))
	none, err := svc.ListUserGrants(ctx, "user-1")
	require.NoError(t, err)
	require.Empty(t, none)
	_, err = svc.ExchangeRefresh(ctx, "android", "", first.RefreshToken, "https://app-two.example.test/mcp", "")
	require.Error(t, err)
	_, err = svc.ExchangeRefresh(ctx, "android", "", second.RefreshToken, "https://app-two.example.test/mcp", "")
	require.Error(t, err)

	// Forgetting a consent leaves the live grant alone; the app can ask again.
	tok3 := issue()
	consents, err = svc.ListUserConsents(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, consents, 1)
	require.NoError(t, svc.RevokeUserConsent(ctx, "user-1", "android", "app-two"))
	consents, err = svc.ListUserConsents(ctx, "user-1")
	require.NoError(t, err)
	require.Empty(t, consents)
	grantList, err := svc.ListUserGrants(ctx, "user-1")
	require.NoError(t, err)
	require.Len(t, grantList, 1)
	rotated3, err := svc.ExchangeRefresh(ctx, "android", "", tok3.RefreshToken, "https://app-two.example.test/mcp", "")
	require.NoError(t, err)
	require.NotEmpty(t, rotated3.RefreshToken)
}

func TestMemoryStoreGrantMetadataAcrossRotation(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	store := memory.New()
	t0 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	t2 := t0.Add(2 * time.Hour)

	base := oauth.RefreshToken{
		CreatedAt:     t0,
		LastUsedAt:    t0,
		AuthTime:      t0,
		ExpiresAt:     t0.Add(24 * time.Hour),
		TokenHash:     "h1",
		FamilyID:      "fam-1",
		ClientID:      "android",
		ApplicationID: "app-two",
		UserID:        "user-1",
		Resource:      "https://app-two.example.test/mcp",
		UserAgent:     "Android 15",
		IP:            "203.0.113.9",
		Scopes:        []string{"mcp"},
	}
	require.NoError(t, store.CreateRefreshToken(ctx, base))

	// A rotation with no new device keeps the original device but bumps last used.
	_, err := store.RotateRefreshToken(ctx, "h1", oauth.RefreshToken{
		TokenHash: "h2",
		ExpiresAt: t0.Add(48 * time.Hour),
	}, t1)
	require.NoError(t, err)
	grants, err := store.ListUserGrants(ctx, "user-1", t1)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	require.Equal(t, "fam-1", grants[0].FamilyID)
	require.True(t, t0.Equal(grants[0].CreatedAt))
	require.True(t, t1.Equal(grants[0].LastUsedAt))
	require.Equal(t, "Android 15", grants[0].UserAgent)
	require.Equal(t, "203.0.113.9", grants[0].IP)

	// A rotation reporting a new device updates it.
	_, err = store.RotateRefreshToken(ctx, "h2", oauth.RefreshToken{
		TokenHash: "h3",
		ExpiresAt: t0.Add(72 * time.Hour),
		UserAgent: "Android 16",
		IP:        "203.0.113.10",
	}, t2)
	require.NoError(t, err)
	grants, err = store.ListUserGrants(ctx, "user-1", t2)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	require.True(t, t2.Equal(grants[0].LastUsedAt))
	require.Equal(t, "Android 16", grants[0].UserAgent)
	require.Equal(t, "203.0.113.10", grants[0].IP)

	// Another user does not see it.
	other, err := store.ListUserGrants(ctx, "user-2", t2)
	require.NoError(t, err)
	require.Empty(t, other)

	// An expired family is not live and cannot be revoked as a live grant.
	expired, err := store.ListUserGrants(ctx, "user-1", t0.Add(73*time.Hour))
	require.NoError(t, err)
	require.Empty(t, expired)
	require.ErrorIs(t, store.RevokeUserGrantFamily(ctx, "user-1", "fam-1", t0.Add(73*time.Hour)), oauth.ErrNotFound)

	// Revoking the family marks every live token revoked; login still works elsewhere.
	require.NoError(t, store.RevokeUserGrantFamily(ctx, "user-1", "fam-1", t2.Add(time.Minute)))
	live, err := store.ListUserGrants(ctx, "user-1", t2.Add(2*time.Minute))
	require.NoError(t, err)
	require.Empty(t, live)
}
