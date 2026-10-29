package jwt_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/jwt"
	"github.com/ralvarezdev/identity/v2/scope"
)

// TestIssuersBindTokensToTheApplication is the issuer conformance test of
// L0-2: every issuer refuses a call without an application in strict mode,
// writes client_id for the application it serves, and refuses the token elsewhere.
func TestIssuersBindTokensToTheApplication(t *testing.T) {
	t.Parallel()

	x := scope.WithApplication(t.Context(), "00000000-0000-7000-8000-0000000000a1", "app-x")
	y := scope.WithApplication(t.Context(), "00000000-0000-7000-8000-0000000000a2", "app-y")

	hs, err := jwt.NewChecked(jwt.Config{
		Secret: secret, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	})
	require.NoError(t, err)
	hs.RequireApplication()

	keyed, _ := newKeyed(t, nil)
	keyed.RequireApplication()

	for name, issuer := range map[string]auth.TokenIssuer{"hs256": hs, "eddsa": keyed} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			//nolint:contextcheck // the subtest owns the context it validates on
			_, err := issuer.IssueAccess(t.Context(), "user-1", auth.Claims{UserID: "user-1"})
			require.ErrorIs(t, err, scope.ErrNoApplication, "strict issue without an application")

			token, err := issuer.IssueAccess(x, "user-1", auth.Claims{UserID: "user-1"})
			require.NoError(t, err)

			claims, err := issuer.ValidateAccess(x, token.Raw)
			require.NoError(t, err)
			require.Equal(t, "00000000-0000-7000-8000-0000000000a1", claims.ClientID)
			require.Equal(t, "user-1", claims.UserID)

			_, err = issuer.ValidateAccess(y, token.Raw)
			require.ErrorIs(t, err, auth.ErrApplicationMismatch)
			require.ErrorIs(t, err, auth.ErrTokenInvalid, "the old sentinel still matches")

			//nolint:contextcheck // the subtest owns the context it validates on
			_, err = issuer.ValidateAccess(t.Context(), token.Raw)
			require.ErrorIs(t, err, scope.ErrNoApplication, "strict validate without an application")
		})
	}
}

// TestIssuerRefusesALegacyTokenWithoutClientID is the forced sign-in of decision 5:
// in strict mode a token minted before client_id existed is refused from the first
// request, with no compatibility window.
func TestIssuerRefusesALegacyTokenWithoutClientID(t *testing.T) {
	t.Parallel()

	legacy, err := jwt.NewChecked(jwt.Config{
		Secret: secret, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	})
	require.NoError(t, err)
	old, err := legacy.IssueAccess(t.Context(), "user-1", auth.Claims{UserID: "user-1"})
	require.NoError(t, err)

	strict, err := jwt.NewChecked(jwt.Config{
		Secret: secret, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	})
	require.NoError(t, err)
	strict.RequireApplication()

	x := scope.WithApplication(t.Context(), "00000000-0000-7000-8000-0000000000a1", "app-x")
	_, err = strict.ValidateAccess(x, old.Raw)
	require.ErrorIs(t, err, auth.ErrApplicationMismatch)
}

// TestVerifierChecksAudienceAndClientID is the resource-server half of L0-3: a
// verifier that knows the application it serves accepts only its tokens.
func TestVerifierChecksAudienceAndClientID(t *testing.T) {
	t.Parallel()

	issuer, key := newKeyed(t, nil)
	issuer.RequireApplication()
	x := scope.WithApplication(t.Context(), "00000000-0000-7000-8000-0000000000a1", "app-x")
	y := scope.WithApplication(t.Context(), "00000000-0000-7000-8000-0000000000a2", "app-y")

	token, err := issuer.IssueAccess(x, "user-1", auth.Claims{UserID: "user-1"})
	require.NoError(t, err)

	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys:               jwt.NewStaticKeys(key.Public()),
		RequireApplication: true,
	})
	require.NoError(t, err)

	claims, err := verifier.ValidateAccessForApplication(
		t.Context(), token.Raw, "app-x", "00000000-0000-7000-8000-0000000000a1",
	)
	require.NoError(t, err)
	require.Equal(t, "user-1", claims.UserID)

	_, err = verifier.ValidateAccessForApplication(
		t.Context(), token.Raw, "app-y", "00000000-0000-7000-8000-0000000000a2",
	)
	require.ErrorIs(t, err, auth.ErrApplicationMismatch)

	_, err = verifier.ValidateAccessForApplication(
		t.Context(), token.Raw, "app-x", "00000000-0000-7000-8000-0000000000a2",
	)
	require.ErrorIs(t, err, auth.ErrApplicationMismatch)

	_, err = verifier.ValidateAccess(t.Context(), token.Raw)
	require.ErrorIs(t, err, scope.ErrNoApplication, "strict verify without an application")

	claims, err = verifier.ValidateAccess(x, token.Raw)
	require.NoError(t, err)
	require.Equal(t, "00000000-0000-7000-8000-0000000000a1", claims.ClientID)

	_, err = verifier.ValidateAccess(y, token.Raw)
	require.ErrorIs(t, err, auth.ErrApplicationMismatch)
}
