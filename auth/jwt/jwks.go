package jwt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// JWK is one public key in a JSON Web Key Set (RFC 7517), Ed25519 as an
// "OKP" key (RFC 8037).
type JWK struct {
	// KTY is the key type, always "OKP".
	KTY string `json:"kty"`
	// CRV is the curve, always "Ed25519".
	CRV string `json:"crv"`
	// X is the base64url public key.
	X string `json:"x"`
	// KID is the key id.
	KID string `json:"kid"`
	// Use is the key use, always "sig".
	Use string `json:"use"`
	// Alg is the signing algorithm, always "EdDSA".
	Alg string `json:"alg"`
}

// JWKS is a JSON Web Key Set, the document a verifier fetches to learn the
// issuer's public keys. It contains public material only.
type JWKS struct {
	// Keys are the published public keys: the active key and any retired keys
	// whose tokens may still be in flight.
	Keys []JWK `json:"keys"`
}

// NewJWKS builds the set that publishes keys.
func NewJWKS(keys ...PublicKey) JWKS {
	set := JWKS{Keys: make([]JWK, 0, len(keys))}
	for _, key := range keys {
		set.Keys = append(set.Keys, JWK{
			KTY: jwkKeyType,
			CRV: jwkCurve,
			X:   base64.RawURLEncoding.EncodeToString(key.Key),
			KID: key.KID,
			Use: "sig",
			Alg: AlgEdDSA,
		})
	}

	return set
}

// JSON returns the set's wire form, ready to serve from a JWKS endpoint.
func (s JWKS) JSON() ([]byte, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("jwt: marshal jwks: %w", err)
	}

	return data, nil
}

// ParseJWKS reads a JWKS document and returns its Ed25519 signing keys. Keys of
// another type or algorithm are skipped, so a mixed set still yields the keys
// this package can verify with.
func ParseJWKS(data []byte) ([]PublicKey, error) {
	var set JWKS
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("jwt: parse jwks: %w", err)
	}

	keys := make([]PublicKey, 0, len(set.Keys))
	for _, jwk := range set.Keys {
		if jwk.KTY != jwkKeyType || jwk.CRV != jwkCurve || (jwk.Use != "" && jwk.Use != "sig") {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(jwk.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: jwk %q has a malformed key", ErrInvalidKey, jwk.KID)
		}
		keys = append(keys, PublicKey{KID: jwk.KID, Key: ed25519.PublicKey(raw)})
	}

	return keys, nil
}
