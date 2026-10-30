package jwt

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
	"uuid"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// ServiceSubjectPrefix prefixes the subject of a service-account token, so a
// verifier can tell a machine caller from a user without a database lookup.
const ServiceSubjectPrefix = "sa:"

// ErrNoSigningKey is returned when a KeyedConfig has no usable Active key.
var ErrNoSigningKey = errors.New("jwt: an active signing key is required")

// KeyedIssuer implements auth.TokenIssuer and auth.AccessTokenTTLIssuer.
var (
	_ auth.TokenIssuer          = (*KeyedIssuer)(nil)
	_ auth.AccessTokenTTLIssuer = (*KeyedIssuer)(nil)
)

// KeyedConfig configures a KeyedIssuer.
type KeyedConfig struct {
	// Active signs every new access token.
	Active SigningKey
	// Retired are former signing keys, kept so tokens signed before a rotation
	// still verify and so the JWKS keeps publishing them until they expire.
	Retired []PublicKey
	// Issuer is written to "iss" and required on validation when non-empty.
	Issuer string
	// Audience is written to "aud" and required on validation when non-empty.
	Audience []string
	// AccessTTL is the lifetime of access tokens.
	AccessTTL time.Duration
	// RefreshTTL is the lifetime of refresh tokens.
	RefreshTTL time.Duration
	// Leeway tolerates this much clock skew when checking exp and nbf.
	Leeway time.Duration
	// NotBefore writes an "nbf" claim equal to the issue time.
	NotBefore bool
}

// KeyedIssuer implements auth.TokenIssuer with EdDSA access tokens carrying a
// "kid" header. Rotating means constructing a new issuer with the new Active
// key and the old one moved to Retired.
type KeyedIssuer struct {
	keys       map[string]ed25519.PublicKey
	issuer     string
	active     SigningKey
	published  []PublicKey
	audience   []string
	rules      claimRules
	accessTTL  time.Duration
	refreshTTL time.Duration
	notBefore  bool
	// requireApplication makes IssueAccess and ValidateAccess refuse a context
	// with no application, instead of falling back to the deployment-wide
	// audience. Set it with RequireApplication.
	requireApplication bool
}

// NewKeyedIssuer validates cfg and returns the issuer.
func NewKeyedIssuer(cfg KeyedConfig) (*KeyedIssuer, error) {
	if len(cfg.Active.Private) == 0 {
		return nil, ErrNoSigningKey
	}
	if err := cfg.Active.validate(); err != nil {
		return nil, err
	}

	active := cfg.Active
	if active.KID == "" {
		active.KID = KeyID(active.Public().Key)
	}

	published := []PublicKey{active.Public()}
	keys := map[string]ed25519.PublicKey{active.KID: active.Public().Key}
	for _, retired := range cfg.Retired {
		if retired.KID == "" || len(retired.Key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: a retired key needs a kid and a public key", ErrInvalidKey)
		}
		if _, dup := keys[retired.KID]; dup {
			continue
		}
		keys[retired.KID] = retired.Key
		published = append(published, retired)
	}

	return &KeyedIssuer{
		keys:      keys,
		active:    active,
		published: published,
		rules: claimRules{
			issuer:   cfg.Issuer,
			audience: append([]string(nil), cfg.Audience...),
			leeway:   cfg.Leeway,
		},
		audience:   append([]string(nil), cfg.Audience...),
		issuer:     cfg.Issuer,
		accessTTL:  cfg.AccessTTL,
		refreshTTL: cfg.RefreshTTL,
		notBefore:  cfg.NotBefore,
	}, nil
}

// JWKS returns the public keys to serve from the issuer's JWKS endpoint.
func (i *KeyedIssuer) JWKS() JWKS {
	return NewJWKS(i.published...)
}

// IssueAccess signs a new EdDSA JWT whose header carries the active key's id.
func (i *KeyedIssuer) IssueAccess(ctx context.Context, subject string, claims auth.Claims) (auth.AccessToken, error) {
	return i.issueAccess(ctx, subject, claims, i.accessTTL)
}

// IssueAccessFor implements auth.AccessTokenTTLIssuer.
func (i *KeyedIssuer) IssueAccessFor(
	ctx context.Context,
	subject string,
	claims auth.Claims,
	ttl time.Duration,
) (auth.AccessToken, error) {
	return i.issueAccess(ctx, subject, claims, cappedTTL(ttl, i.accessTTL))
}

// issueAccess signs one EdDSA JWT for the application on ctx.
func (i *KeyedIssuer) issueAccess(
	ctx context.Context,
	subject string,
	claims auth.Claims,
	ttl time.Duration,
) (auth.AccessToken, error) {
	appID, appCode, err := applicationScope(ctx, i.requireApplication)
	if err != nil {
		return auth.AccessToken{}, err
	}

	return i.sign(subject, claims.UserID, claims.Actor, claims.AuthTime,
		i.audienceFor(appCode), appID, ttl)
}

// RequireApplication makes the issuer refuse a call whose context carries no
// application, so a multi-pool deployment cannot fall back to the
// deployment-wide audience, and every token it mints is bound to an
// application with client_id. It returns the issuer for chaining.
func (i *KeyedIssuer) RequireApplication() *KeyedIssuer {
	i.requireApplication = true
	return i
}

// RequiresApplication reports whether RequireApplication was called.
func (i *KeyedIssuer) RequiresApplication() bool {
	return i.requireApplication
}

// IssueServiceAccess signs an access token for a non-human caller: the subject
// is the service account's client id, there is no user, and the audience is the
// application it was requested for rather than the issuer's configured one.
func (i *KeyedIssuer) IssueServiceAccess(
	_ context.Context,
	clientID string,
	audience []string,
) (auth.AccessToken, error) {
	return i.sign(ServiceSubjectPrefix+clientID, "", "", time.Time{}, audience, "", i.accessTTL)
}

// IssueServiceToken signs the token of the service-account exchange: the subject is
// "sa:<client id>", there is no user, the audience is the application's code and client_id
// its id, so a resource server bound to that application accepts it and no other does.
func (i *KeyedIssuer) IssueServiceToken(
	_ context.Context,
	clientID, appID, appCode string,
) (auth.AccessToken, error) {
	return i.sign(ServiceSubjectPrefix+clientID, "", "", time.Time{}, []string{appCode}, appID, i.accessTTL)
}

// sign mints one EdDSA access token carrying the active key's id.
func (i *KeyedIssuer) sign(
	subject, userID, actor string,
	authTime time.Time,
	audience []string,
	clientID string,
	ttl time.Duration,
) (auth.AccessToken, error) {
	id := uuid.NewV7()
	now := time.Now()
	exp := now.Add(ttl)

	jc := jwtClaims{
		ID:        id.String(),
		Subject:   subject,
		Issuer:    i.issuer,
		Audience:  audience,
		IssuedAt:  gojwt.NewNumericDate(now),
		ExpiresAt: gojwt.NewNumericDate(exp),
		AuthTime:  numericDate(authTime),
		Actor:     actorFor(actor),
		ClientID:  clientID,
		UserID:    userID,
	}
	if i.notBefore {
		jc.NotBefore = gojwt.NewNumericDate(now)
	}

	token := gojwt.NewWithClaims(gojwt.SigningMethodEdDSA, jc)
	token.Header["kid"] = i.active.KID
	raw, err := token.SignedString(i.active.Private)
	if err != nil {
		return auth.AccessToken{}, fmt.Errorf("jwt: sign access token: %w", err)
	}

	return auth.AccessToken{
		ID:        id.String(),
		UserID:    userID,
		Raw:       raw,
		Hash:      tokenhash.Sum(raw),
		ExpiresAt: exp,
	}, nil
}

// IssueRefresh generates an opaque refresh token; it is independent of the
// signing scheme.
func (i *KeyedIssuer) IssueRefresh(
	_ context.Context,
	userID string,
	device auth.DeviceInfo,
) (auth.RefreshToken, error) {
	return newRefreshToken(userID, device, i.refreshTTL)
}

// ValidateAccess verifies an EdDSA token against the active or a retired key.
// It does not check revocation.
//
// When the context is scoped to an application, the token's audience must be
// that application's code and its client_id the application's id: a token minted for
// one application is not accepted while acting for another. With no scope the
// issuer's configured audience applies, as before — unless RequireApplication
// made a missing application a refusal.
func (i *KeyedIssuer) ValidateAccess(ctx context.Context, raw string) (auth.Claims, error) {
	appID, appCode, appErr := applicationScope(ctx, i.requireApplication)
	if appErr != nil {
		return auth.Claims{}, appErr
	}
	rules := i.rules
	if appCode != "" {
		// Compare the application audience below, so a token of another
		// application is an application mismatch, not an invalid token.
		rules.audience = nil
	}

	jc, err := rules.parse(raw, func(kid string) (ed25519.PublicKey, bool) {
		key, ok := i.keys[kid]

		return key, ok
	})
	if err != nil {
		return auth.Claims{}, err
	}
	if err := checkAudience(jc, appCode); err != nil {
		return auth.Claims{}, err
	}
	if err := checkClientID(jc, appID); err != nil {
		return auth.Claims{}, err
	}

	return auth.Claims{
		Subject: jc.Subject, UserID: jc.UserID, TokenID: jc.ID,
		ClientID: jc.ClientID,
		IssuedAt: claimTime(jc.IssuedAt), AuthTime: claimTime(jc.AuthTime), Actor: actorOf(jc),
	}, nil
}

// audienceFor is the audience of a user token: the scoped application's code
// when the context carries one, so a token minted while serving one application
// is valid for that application only; the issuer's configured audience
// otherwise.
func (i *KeyedIssuer) audienceFor(appCode string) []string {
	if appCode != "" {
		return []string{appCode}
	}

	return i.audience
}
