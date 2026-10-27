package identity_test

import (
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/totp"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// newTestBox returns a SecretBox for tests.
func newTestBox(t *testing.T) *totp.SecretBox {
	t.Helper()
	box, err := totp.NewSecretBox(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	return box
}

// newOAuthRigWithBox is newOAuthRig with a SecretBox wired through the config.
func newOAuthRigWithBox(t *testing.T, box auth.SecretBox, cfg func(*identity.OAuthConfig)) oauthRig {
	t.Helper()
	idp := identitytest.NewOAuthProvider("fake", auth.OAuthIdentity{
		Subject: "subject-ada", Email: adaEmail, EmailVerified: true, Name: "Ada",
		Tokens: auth.OAuthTokens{AccessToken: "access-1", RefreshToken: "refresh-1"},
	})
	oc := identity.OAuthConfig{RedirectURL: redirectTemplate, Providers: []auth.OAuthProvider{idp}}
	cfg(&oc)
	svc := identitytest.NewTestService(t,
		identitytest.WithConfig(identity.Config{AuthExtensions: auth.Extensions{SecretBox: box}}),
		identitytest.WithOptions(identity.WithOAuth(oc)),
	)

	return oauthRig{Service: svc, idp: idp}
}
