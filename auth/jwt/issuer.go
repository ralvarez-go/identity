// Package jwt implements auth.TokenIssuer using HS256 JWTs for access tokens
// and cryptographically random opaque strings for refresh tokens.
package jwt

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"uuid"

	gojwt "github.com/golang-jwt/jwt/v5"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/tokenhash"
)

// MinSecretLen is the shortest HS256 signing secret NewChecked accepts: the
// 256-bit key size RFC 7518 §3.2 requires for HS256.
const MinSecretLen = 32

// ErrWeakSecret is returned by NewChecked when the secret is shorter than
// MinSecretLen bytes.
var ErrWeakSecret = errors.New("jwt: signing secret shorter than 32 bytes")

// Issuer implements auth.TokenIssuer and auth.AccessTokenTTLIssuer.
var (
	_ auth.TokenIssuer          = (*Issuer)(nil)
	_ auth.AccessTokenTTLIssuer = (*Issuer)(nil)
)

// jwtClaims is the internal JWT payload.
type jwtClaims struct {
	// AuthTime is the standard auth_time claim: when the user authenticated.
	// Omitted when zero, so a token minted before it existed stays valid.
	AuthTime *gojwt.NumericDate `json:"auth_time,omitempty"`
	// Actor is the "act" claim (RFC 8693): who acts as the subject.
	Actor *actorClaim `json:"act,omitempty"`
	// ClientID is the "client_id" claim of the JWT access-token profile
	// (RFC 9068): the application the token was minted for, whose id plays the
	// client id in this deployment. Omitted when the token was minted outside an
	// application (a single-pool deployment or a legacy token).
	ClientID string `json:"client_id,omitempty"`
	// Scope carries the space-delimited OAuth 2.1 scope string on tokens minted
	// without client_id (bound to the application via aud).
	Scope string `json:"scope,omitempty"`
	gojwt.RegisteredClaims
	UserID string `json:"uid"`
}

// actorClaim is the value of the "act" claim.
type actorClaim struct {
	Subject string `json:"sub"`
}

// Config configures an Issuer built with NewChecked. The zero value of every
// field except Secret, AccessTTL and RefreshTTL leaves the matching claim
// unset, exactly as New behaves.
type Config struct {
	// Secret signs and verifies access tokens; it must be at least MinSecretLen
	// bytes and kept confidential.
	Secret []byte
	// Issuer, when non-empty, is written to the "iss" claim and required on
	// validation.
	Issuer string
	// Audience, when non-empty, is written to the "aud" claim and every entry
	// is required on validation.
	Audience []string
	// AccessTTL is the lifetime of access tokens.
	AccessTTL time.Duration
	// RefreshTTL is the lifetime of refresh tokens.
	RefreshTTL time.Duration
	// Leeway tolerates this much clock skew when checking exp and nbf. iat is
	// written but never validated (the parser does not enable WithIssuedAt), so
	// Leeway does not affect it. Note that Leeway also extends how long an
	// expired access token is still accepted.
	Leeway time.Duration
	// NotBefore writes an "nbf" claim equal to the issue time. A token that has
	// an nbf is always checked against it, whatever this flag says.
	NotBefore bool
}

// Issuer implements auth.TokenIssuer and auth.AccessTokenTTLIssuer.
type Issuer struct {
	issuer     string
	audience   []string
	secret     []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
	leeway     time.Duration
	notBefore  bool
	// requireApplication makes IssueAccess and ValidateAccess refuse a context
	// with no application, instead of falling back to the deployment-wide
	// audience. Set it with RequireApplication.
	requireApplication bool
}

// NewChecked constructs an Issuer from cfg, returning ErrWeakSecret when
// cfg.Secret is shorter than MinSecretLen bytes.
func NewChecked(cfg Config) (*Issuer, error) {
	if len(cfg.Secret) < MinSecretLen {
		return nil, fmt.Errorf("%w (got %d)", ErrWeakSecret, len(cfg.Secret))
	}
	return &Issuer{
		issuer:     cfg.Issuer,
		audience:   append([]string(nil), cfg.Audience...),
		secret:     cfg.Secret,
		accessTTL:  cfg.AccessTTL,
		refreshTTL: cfg.RefreshTTL,
		leeway:     cfg.Leeway,
		notBefore:  cfg.NotBefore,
	}, nil
}

// RequireApplication makes the issuer refuse a call whose context carries no
// application, so a multi-pool deployment cannot fall back to the
// deployment-wide audience, and every token it mints is bound to an
// application with client_id. It returns the issuer for chaining.
func (i *Issuer) RequireApplication() *Issuer {
	i.requireApplication = true
	return i
}

// RequiresApplication reports whether RequireApplication was called.
func (i *Issuer) RequiresApplication() bool {
	return i.requireApplication
}

// IssueAccess signs a new HS256 JWT. The returned AccessToken.Raw is the
// signed string; AccessToken.Hash is its SHA-256 hex digest for storage.
func (i *Issuer) IssueAccess(ctx context.Context, subject string, claims auth.Claims) (auth.AccessToken, error) {
	return i.issueAccess(ctx, subject, claims, i.accessTTL)
}

// IssueAccessFor implements auth.AccessTokenTTLIssuer.
func (i *Issuer) IssueAccessFor(
	ctx context.Context,
	subject string,
	claims auth.Claims,
	ttl time.Duration,
) (auth.AccessToken, error) {
	return i.issueAccess(ctx, subject, claims, cappedTTL(ttl, i.accessTTL))
}

// issueAccess signs one HS256 JWT that expires ttl from now.
func (i *Issuer) issueAccess(
	ctx context.Context,
	subject string,
	claims auth.Claims,
	ttl time.Duration,
) (auth.AccessToken, error) {
	appID, appCode, err := applicationScope(ctx, i.requireApplication)
	if err != nil {
		return auth.AccessToken{}, err
	}
	id, now, exp := i.generateTokenMetadata(ttl)

	// Build and sign JWT claims.
	jc := i.buildAccessClaims(id.String(), subject, claims.UserID, claims.Actor, claims.AuthTime,
		i.audienceFor(appCode), appID, now, exp)
	raw, err := i.signAccessClaims(jc)
	if err != nil {
		return auth.AccessToken{}, err
	}

	return auth.AccessToken{
		ID:        id.String(),
		UserID:    claims.UserID,
		Raw:       raw,
		Hash:      tokenhash.Sum(raw),
		ExpiresAt: exp,
	}, nil
}

// cappedTTL is ttl when it is positive and within accessTTL, accessTTL
// otherwise: an impersonation token never outlives a normal access token.
func cappedTTL(ttl, accessTTL time.Duration) time.Duration {
	if ttl <= 0 || ttl > accessTTL {
		return accessTTL
	}

	return ttl
}

// actorFor builds the "act" claim for actor, nil when there is none.
func actorFor(actor string) *actorClaim {
	if actor == "" {
		return nil
	}

	return &actorClaim{Subject: actor}
}

// actorOf reads the actor out of verified claims.
func actorOf(jc *jwtClaims) string {
	if jc.Actor == nil {
		return ""
	}

	return jc.Actor.Subject
}

// generateTokenMetadata creates the UUID and expiration time for a new token.
func (i *Issuer) generateTokenMetadata(ttl time.Duration) (id uuid.UUID, now, exp time.Time) {
	id = uuid.NewV7()
	now = time.Now()
	exp = now.Add(ttl)
	return
}

// buildAccessClaims constructs JWT claims with registered and custom fields.
func (i *Issuer) buildAccessClaims(
	id, subject, userID, actor string,
	authTime time.Time,
	audience []string,
	clientID string,
	now, exp time.Time,
) jwtClaims {
	jc := jwtClaims{
		ID:        id,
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
	return jc
}

// audienceFor is the audience of a user token: the scoped application's code
// when the context carries one, so a token minted while serving one
// application is valid for that application only; the issuer's configured
// audience otherwise.
func (i *Issuer) audienceFor(appCode string) []string {
	if appCode != "" {
		return []string{appCode}
	}

	return i.audience
}

// signAccessClaims signs the JWT claims with the configured secret.
func (i *Issuer) signAccessClaims(jc jwtClaims) (string, error) {
	token := gojwt.NewWithClaims(gojwt.SigningMethodHS256, jc)
	raw, err := token.SignedString(i.secret)
	if err != nil {
		return "", fmt.Errorf("jwt: sign access token: %w", err)
	}
	return raw, nil
}

// IssueRefresh generates a cryptographically random opaque token. The Raw
// field holds the URL-safe base64 value; Hash is its SHA-256 hex digest.
func (i *Issuer) IssueRefresh(_ context.Context, userID string, device auth.DeviceInfo) (auth.RefreshToken, error) {
	return newRefreshToken(userID, device, i.refreshTTL)
}

// newRefreshToken builds an opaque refresh token valid for ttl. It is shared by
// every issuer in this package: refresh tokens are not JWTs, so the signing
// scheme does not affect them.
func newRefreshToken(userID string, device auth.DeviceInfo, ttl time.Duration) (auth.RefreshToken, error) {
	id := uuid.NewV7()
	raw, err := randomToken(auth.TokenLength)
	if err != nil {
		return auth.RefreshToken{}, fmt.Errorf("jwt: generate refresh token: %w", err)
	}

	now := time.Now()
	return auth.RefreshToken{
		ID:        id.String(),
		UserID:    userID,
		Raw:       raw,
		Hash:      tokenhash.Sum(raw),
		UserAgent: device.UserAgent,
		IP:        device.IP,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}, nil
}

// ValidateAccess parses and verifies an HS256 JWT (and only HS256). Returns auth.ErrTokenExpired
// or auth.ErrTokenInvalid; does NOT check revocation — that is the caller's job.
//
// When the context is scoped to an application, the token's audience must be
// that application's code and its client_id the application's id; a token minted for
// one application is not accepted while acting for another. A strict issuer
// (RequireApplication) refuses a context with no application.
func (i *Issuer) ValidateAccess(ctx context.Context, raw string) (auth.Claims, error) {
	appID, appCode, appErr := applicationScope(ctx, i.requireApplication)
	if appErr != nil {
		return auth.Claims{}, appErr
	}

	// Parse and validate the signature; the application audience and client_id are
	// compared below so a token of another application is an application
	// mismatch, not a generic invalid token.
	audience := i.audienceFor(appCode)
	if appCode != "" {
		audience = nil
	}
	token, err := i.parseAccessToken(raw, audience)
	if err != nil {
		return auth.Claims{}, err
	}

	// Extract and validate claims.
	jc, err := i.extractAccessClaims(token)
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
		Subject:  jc.Subject,
		UserID:   jc.UserID,
		TokenID:  jc.ID,
		ClientID: jc.ClientID,
		IssuedAt: claimTime(jc.IssuedAt),
		AuthTime: claimTime(jc.AuthTime),
		Actor:    actorOf(jc),
	}, nil
}

// parseAccessToken parses a JWT with signature verification. Parsing is pinned
// to HS256 (so HS384/HS512, "none" and asymmetric algorithms are rejected),
// requires an exp claim, and enforces the configured issuer and audience.
// Returns auth.ErrTokenExpired if the token has expired, or auth.ErrTokenInvalid otherwise.
func (i *Issuer) parseAccessToken(raw string, audience []string) (*gojwt.Token, error) {
	opts := []gojwt.ParserOption{
		gojwt.WithValidMethods([]string{gojwt.SigningMethodHS256.Alg()}),
		gojwt.WithExpirationRequired(),
	}
	if i.issuer != "" {
		opts = append(opts, gojwt.WithIssuer(i.issuer))
	}
	if len(audience) > 0 {
		opts = append(opts, gojwt.WithAllAudiences(audience...))
	}
	if i.leeway > 0 {
		opts = append(opts, gojwt.WithLeeway(i.leeway))
	}
	token, err := gojwt.ParseWithClaims(raw, &jwtClaims{}, func(*gojwt.Token) (any, error) {
		return i.secret, nil
	}, opts...)
	if err != nil {
		if errors.Is(err, gojwt.ErrTokenExpired) {
			return nil, auth.ErrTokenExpired
		}
		return nil, auth.ErrTokenInvalid
	}
	return token, nil
}

// extractAccessClaims validates the parsed token and returns the claims.
// Returns auth.ErrTokenInvalid if claims are malformed or token is invalid.
func (i *Issuer) extractAccessClaims(token *gojwt.Token) (*jwtClaims, error) {
	jc, ok := token.Claims.(*jwtClaims)
	if !ok || !token.Valid {
		return nil, auth.ErrTokenInvalid
	}
	return jc, nil
}

// numericDate returns nil for the zero time so the claim is omitted.
func numericDate(t time.Time) *gojwt.NumericDate {
	if t.IsZero() {
		return nil
	}

	return gojwt.NewNumericDate(t)
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
