package jwt

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// ErrNoKeySource is returned when a VerifierConfig has no Keys.
var ErrNoKeySource = errors.New("jwt: a key source is required")

// KeySource resolves the public key published under a key id. A static set and
// a remote JWKS client both satisfy it.
type KeySource interface {
	// Key returns the public key for kid, or false when the issuer does not
	// publish it.
	Key(ctx context.Context, kid string) (ed25519.PublicKey, bool)
}

// StaticKeys is a KeySource over a fixed set of public keys.
type StaticKeys map[string]ed25519.PublicKey

// VerifierConfig configures a Verifier.
type VerifierConfig struct {
	// Keys resolves verification keys: StaticKeys, or a *JWKSClient.
	Keys KeySource
	// Issuer is required on validation when non-empty.
	Issuer string
	// Audience is required on validation when non-empty; an application sets it
	// to its own code so a token minted for another application is rejected.
	Audience []string
	// RequireApplication makes ValidateAccess refuse a context with no
	// application (scope.ErrNoApplication) and require the token's azp, so a
	// resource server serving several applications cannot accept a token
	// deployment-wide by mistake. RequireApplication() does the same after
	// construction.
	RequireApplication bool
	// Leeway tolerates this much clock skew when checking exp and nbf.
	Leeway time.Duration
}

// Verifier validates access tokens with public keys only. It has no signing
// key and no IssueAccess method, so a service that holds one can check tokens
// but can never mint them; it is the verifier-only side of the split that a
// shared HS256 secret cannot provide.
type Verifier struct {
	keys               KeySource
	rules              claimRules
	requireApplication bool
}

// NewStaticKeys indexes keys by key id.
func NewStaticKeys(keys ...PublicKey) StaticKeys {
	set := make(StaticKeys, len(keys))
	for _, key := range keys {
		set[key.KID] = key.Key
	}

	return set
}

// Key implements KeySource.
func (s StaticKeys) Key(_ context.Context, kid string) (ed25519.PublicKey, bool) {
	key, ok := s[kid]

	return key, ok
}

// NewVerifier validates cfg and returns the verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.Keys == nil {
		return nil, ErrNoKeySource
	}

	return &Verifier{
		keys: cfg.Keys,
		rules: claimRules{
			issuer:   cfg.Issuer,
			audience: append([]string(nil), cfg.Audience...),
			leeway:   cfg.Leeway,
		},
		requireApplication: cfg.RequireApplication,
	}, nil
}

// RequireApplication makes ValidateAccess refuse a context with no application
// and require the token's azp to match it. It returns the verifier for chaining.
func (v *Verifier) RequireApplication() *Verifier {
	v.requireApplication = true
	return v
}

// RequiresApplication reports whether RequireApplication was set.
func (v *Verifier) RequiresApplication() bool { return v.requireApplication }

// ValidateAccess verifies an EdDSA access token. HS256 and "none" tokens are
// always rejected here; revocation is not checked.
//
// When the context is scoped to an application, the token must carry that
// application's code as an audience and that application's id as azp: a token
// minted for one application is not accepted while acting for another. With no
// application on the context the verifier's configured audience applies, unless
// RequireApplication made the missing application a refusal.
func (v *Verifier) ValidateAccess(ctx context.Context, raw string) (auth.Claims, error) {
	appID, appCode, appErr := applicationScope(ctx, v.requireApplication)
	if appErr != nil {
		return auth.Claims{}, appErr
	}
	rules := v.rules
	if appCode != "" {
		rules.audience = nil
	}

	jc, err := rules.parse(raw, func(kid string) (ed25519.PublicKey, bool) {
		return v.keys.Key(ctx, kid)
	})
	if err != nil {
		return auth.Claims{}, err
	}
	if err := checkAudience(jc, appCode); err != nil {
		return auth.Claims{}, err
	}
	if err := checkAuthorizedParty(jc, appID); err != nil {
		return auth.Claims{}, err
	}

	return claimsFrom(jc), nil
}

// ValidateAccessFor verifies an access token and requires audience to be one
// of its audiences, in place of the verifier's configured Audience. A service
// that hosts several applications uses it to check a token against the
// application a request names, so a token minted for one application cannot
// act for another. It checks azp only when the context carries an application;
// ValidAccessForApplication names both explicitly.
func (v *Verifier) ValidateAccessFor(ctx context.Context, raw, audience string) (auth.Claims, error) {
	rules := v.rules
	rules.audience = []string{audience}

	jc, err := rules.parse(raw, func(kid string) (ed25519.PublicKey, bool) {
		return v.keys.Key(ctx, kid)
	})
	if err != nil {
		return auth.Claims{}, err
	}
	appID, _, _ := applicationScope(ctx, false)
	if appID != "" {
		// An explicit audience with no application on the context is the
		// pre-azp contract: the caller names the application it serves. When it
		// also scopes the call, the id is checked against azp.
		if err := checkAuthorizedParty(jc, appID); err != nil {
			return auth.Claims{}, err
		}
	}

	return claimsFrom(jc), nil
}

// ValidateAccessForApplication is ValidateAccessFor bound to both halves of the
// application: audience is the application code and appID its id (azp). It is
// the resource-server entry point: the service knows which application it is
// serving, so no scope on the context is needed.
func (v *Verifier) ValidateAccessForApplication(
	ctx context.Context, raw, audience, appID string,
) (auth.Claims, error) {
	rules := v.rules
	rules.audience = nil

	jc, err := rules.parse(raw, func(kid string) (ed25519.PublicKey, bool) {
		return v.keys.Key(ctx, kid)
	})
	if err != nil {
		return auth.Claims{}, err
	}
	if err := checkAudience(jc, audience); err != nil {
		return auth.Claims{}, err
	}
	if err := checkAuthorizedParty(jc, appID); err != nil {
		return auth.Claims{}, err
	}

	return claimsFrom(jc), nil
}

// claimsFrom projects verified JWT claims onto the domain Claims.
func claimsFrom(jc *jwtClaims) auth.Claims {
	return auth.Claims{
		Subject:         jc.Subject,
		UserID:          jc.UserID,
		TokenID:         jc.ID,
		AuthorizedParty: jc.AuthorizedParty,
		IssuedAt:        claimTime(jc.IssuedAt),
		AuthTime:        claimTime(jc.AuthTime),
		Actor:           actorOf(jc),
	}
}
