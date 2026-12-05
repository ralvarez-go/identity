package jwt

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
)

// jwkUseSignature is the JWK "use" of a signing key.
const jwkUseSignature = "sig"

// JWK is one public key in a JSON Web Key Set (RFC 7517): Ed25519 as an "OKP"
// key (RFC 8037), ML-DSA as an "AKP" key (RFC 9964).
type JWK struct {
	// KTY is the key type, "OKP" or "AKP".
	KTY string `json:"kty"`
	// CRV is the curve of an "OKP" key, always "Ed25519".
	CRV string `json:"crv,omitempty"`
	// X is the base64url public key of an "OKP" key.
	X string `json:"x,omitempty"`
	// KID is the key id.
	KID string `json:"kid"`
	// Use is the key use, always "sig".
	Use string `json:"use"`
	// Alg is the signing algorithm, one of Algorithms.
	Alg string `json:"alg"`
	// Pub is the base64url public key of an "AKP" key.
	Pub string `json:"pub,omitempty"`
}

// JWKS is a JSON Web Key Set, the document a verifier fetches to learn the
// issuer's public keys. It contains public material only.
type JWKS struct {
	// Keys are the published public keys: the active key and any retired or
	// not-yet-active ones.
	Keys []JWK `json:"keys"`
}

// NewJWKS builds the set that publishes keys.
func NewJWKS(keys ...PublicKey) JWKS {
	neutral := make([]VerificationKey, len(keys))
	for i, key := range keys {
		neutral[i] = key.VerificationKey()
	}

	return NewVerificationJWKS(neutral...)
}

// NewVerificationJWKS builds the set that publishes keys of any vetted
// algorithm. A key naming an algorithm outside Algorithms is left out.
func NewVerificationJWKS(keys ...VerificationKey) JWKS {
	set := JWKS{Keys: make([]JWK, 0, len(keys))}
	for _, key := range keys {
		s, err := schemeFor(key.Algorithm)
		if err != nil {
			continue
		}
		jwk := s.jwk(key.Key)
		jwk.KID, jwk.Use, jwk.Alg = key.KID, jwkUseSignature, string(key.Algorithm)
		set.Keys = append(set.Keys, jwk)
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
// this function returns. ParseVerificationKeys returns every vetted algorithm.
func ParseJWKS(data []byte) ([]PublicKey, error) {
	all, err := ParseVerificationKeys(data)
	if err != nil {
		return nil, err
	}
	keys := make([]PublicKey, 0, len(all))
	for _, key := range all {
		if pub, ok := key.Key.(ed25519.PublicKey); ok {
			keys = append(keys, PublicKey{KID: key.KID, Key: pub})
		}
	}

	return keys, nil
}

// ParseVerificationKeys reads a JWKS document and returns its signing keys of
// every vetted algorithm. Keys of another type, algorithm or use are skipped; a
// malformed key of a vetted one is an error.
func ParseVerificationKeys(data []byte) ([]VerificationKey, error) {
	var set JWKS
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("jwt: parse jwks: %w", err)
	}

	keys := make([]VerificationKey, 0, len(set.Keys))
	for _, jwk := range set.Keys {
		if jwk.Use != "" && jwk.Use != jwkUseSignature {
			continue
		}
		for _, s := range schemes {
			if !s.owns(jwk) {
				continue
			}
			pub, err := s.parseJWK(jwk)
			if err != nil {
				return nil, err
			}
			keys = append(keys, VerificationKey{Key: pub, KID: jwk.KID, Algorithm: s.name})

			break
		}
	}

	return keys, nil
}
