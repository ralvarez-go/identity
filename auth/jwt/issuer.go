// Package jwt implements auth.TokenIssuer using HS256 JWTs for access tokens
// and cryptographically random opaque strings for refresh tokens.
package jwt

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/ralvarezdev/identity/auth"
)

// jwtClaims is the internal JWT payload.
type jwtClaims struct {
	gojwt.RegisteredClaims
	UserID string `json:"uid"`
}

// Issuer implements auth.TokenIssuer.
type Issuer struct {
	secret     []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
}

// New constructs an Issuer. secret must be kept confidential; it is used to
// sign and verify all access tokens.
func New(secret []byte, accessTTL, refreshTTL time.Duration) *Issuer {
	return &Issuer{
		secret:     secret,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
	}
}

// IssueAccess signs a new HS256 JWT. The returned AccessToken.Raw is the
// signed string; AccessToken.Hash is its SHA-256 hex digest for storage.
func (i *Issuer) IssueAccess(_ context.Context, subject string, claims auth.Claims) (auth.AccessToken, error) {
	id, now, exp, err := i.generateTokenMetadata()
	if err != nil {
		return auth.AccessToken{}, err
	}

	// Build and sign JWT claims.
	jc := i.buildAccessClaims(id.String(), subject, claims.UserID, now, exp)
	raw, err := i.signAccessClaims(jc)
	if err != nil {
		return auth.AccessToken{}, err
	}

	return auth.AccessToken{
		ID:        id.String(),
		UserID:    claims.UserID,
		Raw:       raw,
		Hash:      sha256Hex(raw),
		ExpiresAt: exp,
	}, nil
}

// generateTokenMetadata creates the UUID and expiration time for a new token.
func (i *Issuer) generateTokenMetadata() (uuid.UUID, time.Time, time.Time, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.UUID{}, time.Time{}, time.Time{}, fmt.Errorf("jwt: generate access token id: %w", err)
	}
	now := time.Now()
	exp := now.Add(i.accessTTL)
	return id, now, exp, nil
}

// buildAccessClaims constructs JWT claims with registered and custom fields.
func (i *Issuer) buildAccessClaims(id, subject, userID string, now, exp time.Time) jwtClaims {
	return jwtClaims{
		RegisteredClaims: gojwt.RegisteredClaims{
			ID:        id,
			Subject:   subject,
			IssuedAt:  gojwt.NewNumericDate(now),
			ExpiresAt: gojwt.NewNumericDate(exp),
		},
		UserID: userID,
	}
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
	id, err := uuid.NewV7()
	if err != nil {
		return auth.RefreshToken{}, fmt.Errorf("jwt: generate refresh token id: %w", err)
	}
	raw, err := randomToken(auth.TokenLength)
	if err != nil {
		return auth.RefreshToken{}, fmt.Errorf("jwt: generate refresh token: %w", err)
	}

	return auth.RefreshToken{
		ID:        id.String(),
		UserID:    userID,
		Raw:       raw,
		Hash:      sha256Hex(raw),
		UserAgent: device.UserAgent,
		IP:        device.IP,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(i.refreshTTL),
	}, nil
}

// ValidateAccess parses and verifies an HS256 JWT. Returns auth.ErrTokenExpired
// or auth.ErrTokenInvalid; does NOT check revocation — that is the caller's job.
func (i *Issuer) ValidateAccess(_ context.Context, raw string) (auth.Claims, error) {
	// Parse and validate JWT signature.
	token, err := i.parseAccessToken(raw)
	if err != nil {
		return auth.Claims{}, err
	}

	// Extract and validate claims.
	jc, err := i.extractAccessClaims(token)
	if err != nil {
		return auth.Claims{}, err
	}

	return auth.Claims{
		Subject: jc.Subject,
		UserID:  jc.UserID,
		TokenID: jc.ID,
	}, nil
}

// parseAccessToken parses a JWT with signature verification.
// Returns auth.ErrTokenExpired if the token has expired, or auth.ErrTokenInvalid otherwise.
func (i *Issuer) parseAccessToken(raw string) (*gojwt.Token, error) {
	token, err := gojwt.ParseWithClaims(raw, &jwtClaims{}, func(t *gojwt.Token) (any, error) {
		if _, ok := t.Method.(*gojwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("jwt: unexpected signing method: %v", t.Header["alg"])
		}
		return i.secret, nil
	})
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

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
