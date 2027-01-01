package jwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// AlgEdDSA is the JOSE algorithm name of the asymmetric scheme this package
// signs with: Ed25519 (RFC 8037).
const AlgEdDSA = "EdDSA"

const (
	// jwkKeyType is the JWK "kty" of an Ed25519 key (RFC 8037).
	jwkKeyType = "OKP"
	// jwkCurve is the JWK "crv" of an Ed25519 key.
	jwkCurve = "Ed25519"
)

// ErrInvalidKey is returned when key material cannot be used.
var ErrInvalidKey = errors.New("jwt: invalid key")

// SigningKey is an Ed25519 key pair that can mint access tokens. Only an issuer
// holds one; verifiers hold PublicKey values and so cannot mint.
type SigningKey struct {
	// KID is the key id written to the JWT header. Empty means the RFC 7638
	// thumbprint of the public key, which NewKeyedIssuer fills in.
	KID string
	// Private is the Ed25519 private key.
	Private ed25519.PrivateKey
}

// PublicKey is the verification half of a key: enough to check a signature and
// nothing that can produce one.
type PublicKey struct {
	// KID is the key id the key is published under.
	KID string
	// Key is the Ed25519 public key.
	Key ed25519.PublicKey
}

// jwkThumbprint is the RFC 7638 JWK thumbprint input for an Ed25519 key.
type jwkThumbprint struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
}

// GenerateKey creates a new signing key with its thumbprint key id.
func GenerateKey() (SigningKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SigningKey{}, fmt.Errorf("jwt: generate key: %w", err)
	}

	return SigningKey{KID: KeyID(pub), Private: priv}, nil
}

// ParsePrivateKeyPEM reads a PKCS#8 PEM Ed25519 private key, the format
// `openssl genpkey -algorithm ed25519` writes, so the key can be supplied as a
// secret file. The key id is the public key's thumbprint.
func ParsePrivateKeyPEM(data []byte) (SigningKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return SigningKey{}, fmt.Errorf("%w: no PEM block", ErrInvalidKey)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return SigningKey{}, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return SigningKey{}, fmt.Errorf("%w: not an Ed25519 key", ErrInvalidKey)
	}

	pub, _ := priv.Public().(ed25519.PublicKey)

	return SigningKey{KID: KeyID(pub), Private: priv}, nil
}

// Public returns the verification half of k.
func (k SigningKey) Public() PublicKey {
	pub, _ := k.Private.Public().(ed25519.PublicKey)

	return PublicKey{KID: k.KID, Key: pub}
}

// KeyID returns the RFC 7638 JWK thumbprint of pub, base64url without padding.
// It is stable for a given key, so a key id never has to be stored or assigned.
func KeyID(pub ed25519.PublicKey) string {
	// The thumbprint hashes the required members in lexicographic order.
	canonical, _ := json.Marshal(jwkThumbprint{
		Crv: jwkCurve,
		Kty: jwkKeyType,
		X:   base64.RawURLEncoding.EncodeToString(pub),
	})
	sum := sha256.Sum256(canonical)

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// validate checks the key is a usable Ed25519 pair.
func (k SigningKey) validate() error {
	if len(k.Private) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: private key must be %d bytes", ErrInvalidKey, ed25519.PrivateKeySize)
	}

	return nil
}
