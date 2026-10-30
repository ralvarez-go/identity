// Package oidc is the OpenID Connect adapter for auth.OAuthProvider: issuer
// discovery, the authorization-code flow with PKCE (S256) and ID token
// validation. It is the only package that imports golang.org/x/oauth2 and
// go-oidc, so the identity domain stays free of them. Google, and any provider
// that publishes a discovery document, need no more code than a Config.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/ralvarezdev/identity/v2/auth"
)

// Errors returned by New and Exchange, wrapping the cause.
var (
	// ErrConfig is returned by New for a Config that cannot work.
	ErrConfig = errors.New("oidc: invalid config")

	// ErrNoIDToken is returned by Exchange when the provider's token response
	// carries no ID token.
	ErrNoIDToken = errors.New("oidc: token response has no id_token")

	// ErrNoSubject is returned by Exchange when the ID token has no subject, which
	// would leave nothing to identify the account by.
	ErrNoSubject = errors.New("oidc: id_token has no subject")

	// ErrNonceMismatch is returned by Exchange when the ID token's nonce is not
	// the one the flow started with.
	ErrNonceMismatch = errors.New("oidc: id_token nonce mismatch")
)

var _ auth.OAuthProvider = (*Provider)(nil)

// defaultScopes are requested when Config.Scopes is empty.
var defaultScopes = []string{gooidc.ScopeOpenID, "email", "profile"}

// Config configures a Provider.
type Config struct {
	// HTTPClient, when set, is used for discovery, the key set and the token
	// exchange. Nil uses the default client.
	HTTPClient *http.Client
	// ID is the name the provider is registered and linked under ("google").
	ID string
	// Issuer is the provider's issuer URL; discovery reads
	// Issuer + "/.well-known/openid-configuration" and the ID token's iss must
	// equal it.
	Issuer string
	// ClientID and ClientSecret are the application's credentials. The ID
	// token's audience must contain ClientID.
	ClientID     string
	ClientSecret string
	// Scopes defaults to openid, email and profile.
	Scopes []string
}

// Provider is an OpenID Connect provider. It implements auth.OAuthProvider.
type Provider struct {
	verifier *gooidc.IDTokenVerifier
	client   *http.Client
	id       string
	clientID string
	secret   string
	endpoint oauth2.Endpoint
	scopes   []string
}

// idClaims are the ID token claims the adapter reads.
type idClaims struct {
	Email         string       `json:"email"`
	Name          string       `json:"name"`
	EmailVerified flexibleBool `json:"email_verified"`
}

// flexibleBool reads a JSON boolean, or the strings "true" and "false" some
// providers send for email_verified.
type flexibleBool bool

// New discovers the provider's endpoints and keys from cfg.Issuer, which makes
// a network call: build it at startup so a wrong issuer fails there.
func New(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.ID == "" || cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: ID, Issuer and ClientID are required", ErrConfig)
	}
	if cfg.HTTPClient != nil {
		ctx = gooidc.ClientContext(ctx, cfg.HTTPClient)
	}
	discovered, err := gooidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc: discover %s: %w", cfg.Issuer, err)
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = defaultScopes
	}

	return &Provider{
		verifier: discovered.Verifier(&gooidc.Config{ClientID: cfg.ClientID}),
		client:   cfg.HTTPClient,
		id:       cfg.ID,
		clientID: cfg.ClientID,
		secret:   cfg.ClientSecret,
		endpoint: discovered.Endpoint(),
		scopes:   scopes,
	}, nil
}

// ID implements auth.OAuthProvider.
func (p *Provider) ID() string {
	return p.id
}

// oauthConfig builds the x/oauth2 config for one redirect URI.
func (p *Provider) oauthConfig(redirectURI string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.clientID,
		ClientSecret: p.secret,
		Endpoint:     p.endpoint,
		RedirectURL:  redirectURI,
		Scopes:       p.scopes,
	}
}

// AuthCodeURL implements auth.OAuthProvider.
func (p *Provider) AuthCodeURL(state, nonce, codeChallenge, redirectURI string) string {
	return p.oauthConfig(redirectURI).AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}

// UnmarshalJSON implements json.Unmarshaler.
func (b *flexibleBool) UnmarshalJSON(data []byte) error {
	switch strings.Trim(string(data), `"`) {
	case "true":
		*b = true
	case "false", "null", "":
		*b = false
	default:
		return fmt.Errorf("oidc: email_verified %s is not a boolean", data)
	}

	return nil
}

// Exchange implements auth.OAuthProvider.
func (p *Provider) Exchange(
	ctx context.Context,
	code, verifier, redirectURI, nonce string,
) (auth.OAuthIdentity, error) {
	if p.client != nil {
		ctx = gooidc.ClientContext(ctx, p.client)
	}
	token, err := p.oauthConfig(redirectURI).Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return auth.OAuthIdentity{}, fmt.Errorf("oidc: exchange code: %w", err)
	}
	rawID, _ := token.Extra("id_token").(string)
	if rawID == "" {
		return auth.OAuthIdentity{}, ErrNoIDToken
	}
	idToken, err := p.verifier.Verify(ctx, rawID)
	if err != nil {
		return auth.OAuthIdentity{}, fmt.Errorf("oidc: verify id_token: %w", err)
	}
	if nonce == "" || idToken.Nonce != nonce {
		return auth.OAuthIdentity{}, ErrNonceMismatch
	}
	if idToken.Subject == "" {
		return auth.OAuthIdentity{}, ErrNoSubject
	}
	var claims idClaims
	if err = idToken.Claims(&claims); err != nil {
		return auth.OAuthIdentity{}, fmt.Errorf("oidc: read id_token claims: %w", err)
	}

	return auth.OAuthIdentity{
		Subject:       idToken.Subject,
		Email:         claims.Email,
		Name:          claims.Name,
		EmailVerified: bool(claims.EmailVerified),
		Tokens: auth.OAuthTokens{
			AccessToken:  token.AccessToken,
			RefreshToken: token.RefreshToken,
			IDToken:      rawID,
			Expiry:       token.Expiry,
		},
	}, nil
}
