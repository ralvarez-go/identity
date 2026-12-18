package jwt

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"go.ralva.dev/identity/v3/auth"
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
	// Keys resolves verification keys: StaticKeys, StaticVerificationKeys, or a
	// *JWKSClient. A source that is also a VerificationKeySource resolves keys of
	// any vetted algorithm.
	Keys KeySource
	// Accept is the algorithm allow-list. Empty means EdDSA only: accepting
	// another algorithm is a deployment's choice, never the token's. List two
	// while an issuer moves from one to the other. ParseAlgorithms reads it from
	// configuration.
	Accept []Algorithm
	// Issuer is required on validation when non-empty.
	Issuer string
	// Audience is required on validation when non-empty; an application sets it
	// to its own code so a token minted for another application is rejected.
	Audience []string
	// RequireApplication makes ValidateAccess refuse a context with no
	// application (scope.ErrNoApplication) and require the token's client_id, so a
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
	accept, err := allowList(cfg.Accept, []Algorithm{AlgorithmEdDSA})
	if err != nil {
		return nil, err
	}

	return &Verifier{
		keys: cfg.Keys,
		rules: claimRules{
			issuer:   cfg.Issuer,
			audience: append([]string(nil), cfg.Audience...),
			accept:   accept,
			leeway:   cfg.Leeway,
		},
		requireApplication: cfg.RequireApplication,
	}, nil
}

// RequireApplication makes ValidateAccess refuse a context with no application
// and require the token's client_id to match it. It returns the verifier for chaining.
func (v *Verifier) RequireApplication() *Verifier {
	v.requireApplication = true
	return v
}

// RequiresApplication reports whether RequireApplication was set.
func (v *Verifier) RequiresApplication() bool {
	return v.requireApplication
}

// AcceptedAlgorithms is the allow-list the verifier applies; report it so an
// issuer can check it before switching algorithms.
func (v *Verifier) AcceptedAlgorithms() []Algorithm {
	return slices.Clone(v.rules.accept)
}

// keyFor resolves kid through the configured source.
func (v *Verifier) keyFor(ctx context.Context) func(kid string) (VerificationKey, bool) {
	return func(kid string) (VerificationKey, bool) {
		if source, ok := v.keys.(VerificationKeySource); ok {
			return source.VerificationKey(ctx, kid)
		}
		pub, ok := v.keys.Key(ctx, kid)
		if !ok {
			return VerificationKey{}, false
		}

		return PublicKey{KID: kid, Key: pub}.VerificationKey(), true
	}
}

// ValidateAccess verifies an access token signed with an allowed algorithm. HS256
// and "none" tokens are always rejected here; revocation is not checked.
//
// When the context is scoped to an application, the token must carry that
// application's code as an audience and that application's id as client_id: a token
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

	jc, err := rules.parse(raw, v.keyFor(ctx))
	if err != nil {
		return auth.Claims{}, err
	}
	if err := checkAudience(jc, appCode); err != nil {
		return auth.Claims{}, err
	}
	if err := checkClientIDOrOAuthScope(jc, appID); err != nil {
		return auth.Claims{}, err
	}

	return claimsFrom(jc), nil
}

// ValidateAccessFor verifies an access token and requires audience to be one
// of its audiences, in place of the verifier's configured Audience. A service
// that hosts several applications uses it to check a token against the
// application a request names, so a token minted for one application cannot
// act for another. It checks client_id only when the context carries an application;
// ValidAccessForApplication names both explicitly.
func (v *Verifier) ValidateAccessFor(ctx context.Context, raw, audience string) (auth.Claims, error) {
	rules := v.rules
	rules.audience = []string{audience}

	jc, err := rules.parse(raw, v.keyFor(ctx))
	if err != nil {
		return auth.Claims{}, err
	}
	appID, _, _ := applicationScope(ctx, false)
	if appID != "" {
		// An explicit audience with no application on the context is the
		// pre-client_id contract: the caller names the application it serves. When it
		// also scopes the call, the id is checked against client_id.
		if err := checkClientID(jc, appID); err != nil {
			return auth.Claims{}, err
		}
	}

	return claimsFrom(jc), nil
}

// PeekSubject returns the "sub" claim of a token WITHOUT verifying it. It is only a lookup
// key: the caller reads which service account the token claims to be, loads that account's
// application, and then verifies the whole token with ValidateAccessForApplication. Never
// trust the result for anything else.
func (v *Verifier) PeekSubject(raw string) (string, bool) {
	claims := gojwt.MapClaims{}
	if _, _, err := gojwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return "", false
	}
	sub, err := claims.GetSubject()
	if err != nil || sub == "" {
		return "", false
	}

	return sub, true
}

// ValidateAccessForApplication is ValidateAccessFor bound to both halves of the
// application: audience is the application code and appID its id (client_id). It is
// the resource-server entry point: the service knows which application it is
// serving, so no scope on the context is needed.
func (v *Verifier) ValidateAccessForApplication(
	ctx context.Context, raw, audience, appID string,
) (auth.Claims, error) {
	rules := v.rules
	rules.audience = nil

	jc, err := rules.parse(raw, v.keyFor(ctx))
	if err != nil {
		return auth.Claims{}, err
	}
	if err := checkAudience(jc, audience); err != nil {
		return auth.Claims{}, err
	}
	if err := checkClientID(jc, appID); err != nil {
		return auth.Claims{}, err
	}

	return claimsFrom(jc), nil
}

// claimsFrom projects verified JWT claims onto the domain Claims.
func claimsFrom(jc *jwtClaims) auth.Claims {
	return auth.Claims{
		Subject:  jc.Subject,
		UserID:   jc.UserID,
		TokenID:  jc.ID,
		ClientID: jc.ClientID,
		IssuedAt: claimTime(jc.IssuedAt),
		AuthTime: claimTime(jc.AuthTime),
		Actor:    actorOf(jc),
	}
}
