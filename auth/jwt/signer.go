package jwt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"
	"uuid"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// PEM block types of the key files this package reads and writes.
const (
	privateKeyBlock = "PRIVATE KEY"
	publicKeyBlock  = "PUBLIC KEY"
)

var (
	_ KeySource             = StaticVerificationKeys(nil)
	_ VerificationKeySource = StaticVerificationKeys(nil)
	_ VerificationKeySource = (*JWKSClient)(nil)
)

// OAuthAccessInput carries the claims needed to sign an OAuth 2.1 access token.
type OAuthAccessInput struct {
	AuthTime time.Time
	Now      time.Time
	JTI      string
	UserID   string
	Issuer   string
	Scope    string
	Audience []string
	TTL      time.Duration
}

type oauthAccessClaims struct {
	AuthTime *gojwt.NumericDate `json:"auth_time,omitempty"`
	Scope    string             `json:"scope,omitempty"`
	gojwt.RegisteredClaims
	UserID string `json:"uid"`
}

// comparableKey is the equality every standard library public key implements.
type comparableKey interface {
	Equal(other crypto.PublicKey) bool
}

// Signer is a private signing key of any vetted algorithm, bound to that one
// algorithm by its key type. It is the algorithm-neutral form of SigningKey; set
// KeyedConfig.Signer to issue with it. The zero value holds no key.
type Signer struct {
	key crypto.Signer
	kid string
	alg Algorithm
}

// VerificationKey is the public half of a key of any vetted algorithm: the
// algorithm-neutral form of PublicKey.
type VerificationKey struct {
	// Key is the public key: an ed25519.PublicKey for EdDSA, an *mldsa.PublicKey
	// for the ML-DSA algorithms.
	Key crypto.PublicKey
	// KID is the key id the key is published under.
	KID string
	// Algorithm is the only algorithm the key verifies.
	Algorithm Algorithm
}

// VerificationKeySource is a KeySource that resolves keys of any vetted
// algorithm. A Verifier uses it when its Keys implement it; a source that only
// implements KeySource yields Ed25519 keys.
type VerificationKeySource interface {
	// VerificationKey returns the key published under kid, or false.
	VerificationKey(ctx context.Context, kid string) (VerificationKey, bool)
}

// StaticVerificationKeys is a fixed key set of any vetted algorithms. It is a
// KeySource, so it goes in VerifierConfig.Keys.
type StaticVerificationKeys map[string]VerificationKey

// NewStaticVerificationKeys indexes keys by key id.
func NewStaticVerificationKeys(keys ...VerificationKey) StaticVerificationKeys {
	set := make(StaticVerificationKeys, len(keys))
	for _, key := range keys {
		set[key.KID] = key
	}

	return set
}

// VerificationKey implements VerificationKeySource.
func (s StaticVerificationKeys) VerificationKey(_ context.Context, kid string) (VerificationKey, bool) {
	key, ok := s[kid]

	return key, ok
}

// Key implements KeySource: it reports the Ed25519 keys of the set only.
func (s StaticVerificationKeys) Key(_ context.Context, kid string) (ed25519.PublicKey, bool) {
	pub, ok := s[kid].Key.(ed25519.PublicKey)

	return pub, ok
}

// GenerateSigner creates a new key of alg with its thumbprint key id.
func GenerateSigner(alg Algorithm) (Signer, error) {
	s, err := schemeFor(alg)
	if err != nil {
		return Signer{}, err
	}
	key, err := s.generate()
	if err != nil {
		return Signer{}, err
	}

	return NewSigner("", key)
}

// NewSigner wraps a private key: an ed25519.PrivateKey or an *mldsa.PrivateKey.
// The algorithm follows the key. An empty kid means the key's thumbprint.
func NewSigner(kid string, key crypto.Signer) (Signer, error) {
	if key == nil {
		return Signer{}, ErrNoSigningKey
	}
	if private, ok := key.(ed25519.PrivateKey); ok && len(private) != ed25519.PrivateKeySize {
		return Signer{}, fmt.Errorf("%w: private key must be %d bytes", ErrInvalidKey, ed25519.PrivateKeySize)
	}
	public := key.Public()
	s, err := schemeOf(public)
	if err != nil {
		return Signer{}, err
	}
	if kid == "" {
		kid = s.thumbprint(public)
	}

	return Signer{key: key, kid: kid, alg: s.name}, nil
}

// ParseSignerPEM reads a PKCS#8 PEM private key of any vetted algorithm, so the
// algorithm a deployment signs with is chosen by the key file it mounts. The key
// id is the public key's thumbprint.
func ParseSignerPEM(data []byte) (Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return Signer{}, fmt.Errorf("%w: no PEM block", ErrInvalidKey)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Signer{}, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return Signer{}, fmt.Errorf("%w: not a signing key", ErrInvalidKey)
	}

	return NewSigner("", key)
}

// Signer returns k as an algorithm-neutral signer.
func (k SigningKey) Signer() (Signer, error) {
	if err := k.validate(); err != nil {
		return Signer{}, err
	}

	return NewSigner(k.KID, k.Private)
}

// IsZero reports whether s holds no key.
func (s Signer) IsZero() bool {
	return s.key == nil
}

// Algorithm is the algorithm s signs with.
func (s Signer) Algorithm() Algorithm {
	return s.alg
}

// KID is the key id written to the header of what s signs.
func (s Signer) KID() string {
	return s.kid
}

// VerificationKey returns the public half of s; the zero value for no key.
func (s Signer) VerificationKey() VerificationKey {
	if s.key == nil {
		return VerificationKey{}
	}

	return VerificationKey{Key: s.key.Public(), KID: s.kid, Algorithm: s.alg}
}

// MarshalPEM returns the private key as PKCS#8 PEM, the form ParseSignerPEM
// reads. The result is a secret.
func (s Signer) MarshalPEM() ([]byte, error) {
	if s.key == nil {
		return nil, ErrNoSigningKey
	}
	der, err := x509.MarshalPKCS8PrivateKey(s.key)
	if err != nil {
		return nil, fmt.Errorf("jwt: marshal private key: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: privateKeyBlock, Bytes: der}), nil
}

// SignOAuthAccess signs an OAuth 2.1 JWT access token carrying uid, aud, scope, and optional auth_time.
func (s Signer) SignOAuthAccess(in OAuthAccessInput) (string, error) {
	if s.IsZero() {
		return "", ErrNoSigningKey
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	jti := in.JTI
	if jti == "" {
		jti = uuid.New().String()
	}
	reg := gojwt.RegisteredClaims{
		ID:        jti,
		Subject:   in.UserID,
		Issuer:    in.Issuer,
		Audience:  append([]string(nil), in.Audience...),
		IssuedAt:  gojwt.NewNumericDate(now),
		ExpiresAt: gojwt.NewNumericDate(now.Add(in.TTL)),
	}
	claims := oauthAccessClaims{
		Scope:            in.Scope,
		UserID:           in.UserID,
		RegisteredClaims: reg,
	}
	if !in.AuthTime.IsZero() {
		claims.AuthTime = gojwt.NewNumericDate(in.AuthTime)
	}

	return s.sign(claims)
}

// SignClaims writes claims as a compact JWS carrying s's key id and algorithm.
func (s Signer) SignClaims(claims gojwt.Claims) (string, error) {
	if s.IsZero() {
		return "", ErrNoSigningKey
	}

	return s.sign(claims)
}

// sign writes claims as a compact JWS carrying the key id.
func (s Signer) sign(claims gojwt.Claims) (string, error) {
	sc, err := schemeFor(s.alg)
	if err != nil {
		return "", err
	}
	token := gojwt.NewWithClaims(sc.method, claims)
	token.Header["kid"] = s.kid
	raw, err := token.SignedString(s.key)
	if err != nil {
		return "", fmt.Errorf("jwt: sign with %s: %w", s.alg, err)
	}

	return raw, nil
}

// String names the algorithm and key id and never the key, so a printed or
// logged configuration cannot leak it.
func (s Signer) String() string {
	return fmt.Sprintf("jwt.Signer{alg: %s, kid: %s}", s.alg, s.kid)
}

// GoString is String, for the %#v verb.
func (s Signer) GoString() string {
	return s.String()
}

// NewVerificationKey wraps a public key: an ed25519.PublicKey or an
// *mldsa.PublicKey. The algorithm follows the key. An empty kid means the key's
// thumbprint.
func NewVerificationKey(kid string, key crypto.PublicKey) (VerificationKey, error) {
	s, err := schemeOf(key)
	if err != nil {
		return VerificationKey{}, err
	}
	if kid == "" {
		kid = s.thumbprint(key)
	}

	return VerificationKey{Key: key, KID: kid, Algorithm: s.name}, nil
}

// ParsePublicKeyPEM reads a PKIX PEM public key of any vetted algorithm, the
// form VerificationKey.MarshalPEM writes.
func ParsePublicKeyPEM(data []byte) (VerificationKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return VerificationKey{}, fmt.Errorf("%w: no PEM block", ErrInvalidKey)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return VerificationKey{}, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	return NewVerificationKey("", parsed)
}

// MarshalPEM returns the public key as PKIX PEM.
func (k VerificationKey) MarshalPEM() ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(k.Key)
	if err != nil {
		return nil, fmt.Errorf("jwt: marshal public key: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: publicKeyBlock, Bytes: der}), nil
}

// VerificationKey returns k as an algorithm-neutral verification key.
func (k PublicKey) VerificationKey() VerificationKey {
	return VerificationKey{Key: k.Key, KID: k.KID, Algorithm: AlgorithmEdDSA}
}

// validate checks that the key is usable under the algorithm it names.
func (k VerificationKey) validate() error {
	s, err := schemeFor(k.Algorithm)
	if err != nil {
		return err
	}
	if k.KID == "" || !s.matches(k.Key) {
		return fmt.Errorf("%w: a verification key needs a kid and a %s public key", ErrInvalidKey, k.Algorithm)
	}

	return nil
}

// publicKeyEqual reports whether a and b are the same public key.
func publicKeyEqual(a, b crypto.PublicKey) bool {
	key, ok := a.(comparableKey)

	return ok && key.Equal(b)
}
