package jwt

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// ed25519Scheme is EdDSA over Ed25519, an "OKP" JWK (RFC 8037).
func ed25519Scheme() scheme {
	return scheme{
		name:   AlgorithmEdDSA,
		method: gojwt.SigningMethodEdDSA,
		generate: func() (crypto.Signer, error) {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("jwt: generate key: %w", err)
			}

			return priv, nil
		},
		matches: func(pub crypto.PublicKey) bool {
			key, ok := pub.(ed25519.PublicKey)

			return ok && len(key) == ed25519.PublicKeySize
		},
		jwk: func(pub crypto.PublicKey) JWK {
			key, _ := pub.(ed25519.PublicKey)

			return JWK{KTY: jwkKeyType, CRV: jwkCurve, X: base64.RawURLEncoding.EncodeToString(key)}
		},
		owns: func(k JWK) bool {
			return k.KTY == jwkKeyType && k.CRV == jwkCurve && (k.Alg == "" || k.Alg == AlgEdDSA)
		},
		parseJWK: func(k JWK) (crypto.PublicKey, error) {
			raw, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("%w: jwk %q has a malformed key", ErrInvalidKey, k.KID)
			}

			return ed25519.PublicKey(raw), nil
		},
		thumbprint: func(pub crypto.PublicKey) string {
			key, _ := pub.(ed25519.PublicKey)

			return KeyID(key)
		},
	}
}
