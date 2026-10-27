package auth

import (
	"context"
	"errors"
	"time"
)

// The errors the OAuth sign-in reports, named after Better Auth's catalog so
// a consumer mapping them to responses has familiar names. The cause of
// ErrOAuthExchangeFailed is wrapped for logs and must not reach a client.
var (
	// ErrOAuthStateInvalid is returned when the state names no ceremony, the
	// ceremony expired or was already used, the binding token does not match,
	// or the ceremony belongs to another provider.
	ErrOAuthStateInvalid = errors.New("auth: oauth state invalid, expired or already used")

	// ErrOAuthProviderUnknown is returned for a provider id that is not
	// configured.
	ErrOAuthProviderUnknown = errors.New("auth: oauth provider unknown")

	// ErrOAuthExchangeFailed is returned when the provider rejected the code or
	// returned an ID token that does not validate (signature, issuer, audience,
	// expiry or nonce).
	ErrOAuthExchangeFailed = errors.New("auth: oauth code exchange failed")

	// ErrOAuthAccountNotLinked is returned when the provider identity matches no
	// account and cannot create or link one, because its email is missing or not
	// verified. A signed-in user can link it explicitly.
	ErrOAuthAccountNotLinked = errors.New("auth: oauth identity is not linked to an account")

	// ErrOAuthSignUpDisabled is returned when a provider identity has no account
	// and creating one is not allowed.
	ErrOAuthSignUpDisabled = errors.New("auth: oauth sign-up is disabled")

	// ErrOAuthReturnToNotTrusted is returned when the return URL is neither a
	// relative path nor an origin on the trusted list.
	ErrOAuthReturnToNotTrusted = errors.New("auth: oauth return URL is not trusted")
)

// OAuthProvider is an external identity provider, driven through the
// authorization-code flow with PKCE. The OpenID Connect adapter lives in
// auth/oidc; a test double lives in identitytest.
type OAuthProvider interface {
	// ID is the stable name the provider is registered and linked under; it
	// is the Provider of every Account it creates.
	ID() string

	// AuthCodeURL returns the URL to send the browser to. state, nonce and the
	// S256 codeChallenge are put in it, and redirectURI is the fixed callback.
	AuthCodeURL(state, nonce, codeChallenge, redirectURI string) string

	// Exchange trades the authorization code for the user's identity. It sends
	// the PKCE verifier and redirectURI, and validates the ID token: signature,
	// issuer, audience, expiry and that its nonce equals nonce. A failure is an
	// error; the caller reports it as ErrOAuthExchangeFailed.
	Exchange(ctx context.Context, code, verifier, redirectURI, nonce string) (OAuthIdentity, error)
}

// OAuthIdentity is who the provider says the user is.
type OAuthIdentity struct {
	// Tokens is what the provider issued. It is only kept when the consumer
	// enables storing provider tokens, and then only sealed.
	Tokens OAuthTokens
	// Subject is the provider's stable id for the user; with the provider id it
	// identifies the account.
	Subject string
	// Email and Name are what the provider reports; Email is only trusted
	// together with EmailVerified.
	Email string
	Name  string
	// EmailVerified is the provider's assertion that the user controls Email.
	EmailVerified bool
}

// OAuthTokens are the tokens a provider issued for a user.
type OAuthTokens struct {
	Expiry       time.Time `json:"expiry,omitzero"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
}

// ExternalAuthenticator is implemented by *Service. It signs in a user whose
// identity an external provider already proved, so the password step does not
// apply but everything after it does. Callers type-assert, as for the other
// optional capabilities.
type ExternalAuthenticator interface {
	// AuthenticateExternal checks that the user may sign in (ErrUserInactive for
	// a disabled or unverified account) and returns the same Result a password
	// login does: a TokenPair, or NeedsTwoFA with a pre-auth token when the user
	// has TOTP enabled. A provider login is a first factor and never skips the
	// second one.
	AuthenticateExternal(ctx context.Context, userID string, device DeviceInfo) (Result, error)
}
