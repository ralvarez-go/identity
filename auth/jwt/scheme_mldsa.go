package jwt

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// The post-quantum algorithms (FIPS 204, JOSE encoding of RFC 9964). ML-DSA-65
// is the one to choose; ML-DSA-44 is for short-lived tokens where size matters
// (ADR 0012). Neither is used unless a configuration names it.
const (
	// AlgorithmMLDSA44 is ML-DSA with the ML-DSA-44 parameter set.
	AlgorithmMLDSA44 Algorithm = "ML-DSA-44"
	// AlgorithmMLDSA65 is ML-DSA with the ML-DSA-65 parameter set.
	AlgorithmMLDSA65 Algorithm = "ML-DSA-65"
)

// jwkKeyTypeAKP is the JWK "kty" of an algorithm key pair (RFC 9964).
const jwkKeyTypeAKP = "AKP"

// mldsaMethod is the JWT signing method of one ML-DSA parameter set, over the
// standard library: golang-jwt has none. It signs with the empty context string,
// as RFC 9964 requires.
type mldsaMethod struct {
	params mldsa.Parameters
}

// init registers the ML-DSA methods, which is how the parser resolves a header's
// "alg". A method already registered under the name is left in place: it cannot
// verify with the key types this package passes, so the result is a refusal.
func init() { //nolint:gochecknoinits // golang-jwt only resolves algorithms from its global registry
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65()} {
		method := mldsaMethod{params: params}
		if gojwt.GetSigningMethod(method.Alg()) == nil {
			gojwt.RegisterSigningMethod(method.Alg(), func() gojwt.SigningMethod { return method })
		}
	}
}

// Alg implements gojwt.SigningMethod: the parameter set's name is the JOSE name.
func (m mldsaMethod) Alg() string {
	return m.params.String()
}

// Sign implements gojwt.SigningMethod.
func (m mldsaMethod) Sign(signingString string, key any) ([]byte, error) {
	private, ok := key.(*mldsa.PrivateKey)
	if !ok || private.PublicKey().Parameters() != m.params {
		return nil, fmt.Errorf("%w: %s needs its own private key", gojwt.ErrInvalidKeyType, m.Alg())
	}
	signature, err := private.Sign(nil, []byte(signingString), &mldsa.Options{})
	if err != nil {
		return nil, fmt.Errorf("jwt: %s sign: %w", m.Alg(), err)
	}

	return signature, nil
}

// Verify implements gojwt.SigningMethod.
func (m mldsaMethod) Verify(signingString string, signature []byte, key any) error {
	public, ok := key.(*mldsa.PublicKey)
	if !ok || public.Parameters() != m.params {
		return fmt.Errorf("%w: %s needs its own public key", gojwt.ErrInvalidKeyType, m.Alg())
	}
	if err := mldsa.Verify(public, []byte(signingString), signature, &mldsa.Options{}); err != nil {
		return fmt.Errorf("%w: %w", gojwt.ErrTokenSignatureInvalid, err)
	}

	return nil
}

// mldsaScheme is one ML-DSA parameter set, an "AKP" JWK (RFC 9964).
func mldsaScheme(alg Algorithm, params mldsa.Parameters) scheme {
	return scheme{
		name:   alg,
		method: mldsaMethod{params: params},
		generate: func() (crypto.Signer, error) {
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				return nil, fmt.Errorf("jwt: generate %s key: %w", alg, err)
			}

			return key, nil
		},
		matches: func(pub crypto.PublicKey) bool {
			key, ok := pub.(*mldsa.PublicKey)

			return ok && key != nil && key.Parameters() == params
		},
		jwk: func(pub crypto.PublicKey) JWK {
			return JWK{KTY: jwkKeyTypeAKP, Pub: mldsaPub(pub)}
		},
		owns: func(k JWK) bool {
			// "alg" is required for an AKP key: it alone names the parameter set.
			return k.KTY == jwkKeyTypeAKP && k.Alg == string(alg)
		},
		parseJWK: func(k JWK) (crypto.PublicKey, error) {
			raw, err := base64.RawURLEncoding.DecodeString(k.Pub)
			if err != nil {
				return nil, fmt.Errorf("%w: jwk %q has a malformed key", ErrInvalidKey, k.KID)
			}
			key, err := mldsa.NewPublicKey(params, raw)
			if err != nil {
				return nil, fmt.Errorf("%w: jwk %q: %w", ErrInvalidKey, k.KID, err)
			}

			return key, nil
		},
		thumbprint: func(pub crypto.PublicKey) string {
			// The required members in lexicographic order (RFC 9964 section 6).
			canonical, _ := json.Marshal(struct {
				Alg string `json:"alg"`
				Kty string `json:"kty"`
				Pub string `json:"pub"`
			}{Alg: string(alg), Kty: jwkKeyTypeAKP, Pub: mldsaPub(pub)})
			sum := sha256.Sum256(canonical)

			return base64.RawURLEncoding.EncodeToString(sum[:])
		},
	}
}

// mldsaPub is the base64url public key of an ML-DSA key.
func mldsaPub(pub crypto.PublicKey) string {
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return ""
	}

	return base64.RawURLEncoding.EncodeToString(key.Bytes())
}
