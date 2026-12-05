package jwt

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"
	"slices"
	"strings"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// AlgorithmEdDSA is Ed25519 (RFC 8037), the algorithm of a configuration that
// names none.
const AlgorithmEdDSA Algorithm = AlgEdDSA

var (
	// ErrUnknownAlgorithm is returned for an algorithm outside Algorithms.
	ErrUnknownAlgorithm = errors.New("jwt: unknown signing algorithm")
	// ErrAlgorithmNotAllowed is returned when a configured key uses an algorithm
	// the configured allow-list leaves out.
	ErrAlgorithmNotAllowed = errors.New("jwt: signing algorithm not in the allow-list")
)

// schemes is the vetted list, in the order Algorithms reports it.
var schemes = []scheme{
	ed25519Scheme(),
	mldsaScheme(AlgorithmMLDSA44, mldsa.MLDSA44()),
	mldsaScheme(AlgorithmMLDSA65, mldsa.MLDSA65()),
}

// Algorithm is the JOSE name of a signing algorithm this package vets. The list
// is fixed in code (ADR 0012): a deployment selects from it by configuration and
// cannot define its own.
type Algorithm string

// scheme is everything the package needs to know about one algorithm. Adding an
// algorithm is adding one scheme to schemes; no caller changes.
type scheme struct {
	// method signs and verifies the JWT signing string.
	method gojwt.SigningMethod
	// generate creates a new private key.
	generate func() (crypto.Signer, error)
	// matches reports whether pub is a usable public key of this algorithm.
	matches func(pub crypto.PublicKey) bool
	// jwk writes the public members of pub: kty and the key material.
	jwk func(pub crypto.PublicKey) JWK
	// owns reports whether a JWK claims to be a key of this algorithm.
	owns func(k JWK) bool
	// parseJWK reads the public key of a JWK that owns accepted.
	parseJWK func(k JWK) (crypto.PublicKey, error)
	// thumbprint is the RFC 7638 key id of pub.
	thumbprint func(pub crypto.PublicKey) string
	name       Algorithm
}

// Algorithms returns every algorithm this package can sign and verify with. It
// is not an allow-list: what a verifier accepts is its configuration.
func Algorithms() []Algorithm {
	out := make([]Algorithm, len(schemes))
	for i := range schemes {
		out[i] = schemes[i].name
	}

	return out
}

// ParseAlgorithm reads a configured algorithm name. The match is exact, as JOSE
// names are case-sensitive; surrounding space is ignored.
func ParseAlgorithm(name string) (Algorithm, error) {
	s, err := schemeFor(Algorithm(strings.TrimSpace(name)))
	if err != nil {
		return "", err
	}

	return s.name, nil
}

// ParseAlgorithms reads a comma-separated allow-list, the form an environment
// variable or a flag carries ("EdDSA,ML-DSA-65"). An empty list returns nil,
// which every configuration reads as its default; an unknown name or an empty
// element is an error, so a typo cannot narrow or widen the list silently.
func ParseAlgorithms(list string) ([]Algorithm, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}

	var out []Algorithm
	for name := range strings.SplitSeq(list, ",") {
		alg, err := ParseAlgorithm(name)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, alg) {
			out = append(out, alg)
		}
	}

	return out, nil
}

// String returns the JOSE name.
func (a Algorithm) String() string {
	return string(a)
}

// UnmarshalText implements encoding.TextUnmarshaler, so a configuration decoder
// rejects a name outside the list.
func (a *Algorithm) UnmarshalText(text []byte) error {
	parsed, err := ParseAlgorithm(string(text))
	if err != nil {
		return err
	}
	*a = parsed

	return nil
}

// schemeFor returns the scheme of alg.
func schemeFor(alg Algorithm) (scheme, error) {
	for i := range schemes {
		if schemes[i].name == alg {
			return schemes[i], nil
		}
	}

	return scheme{}, fmt.Errorf("%w: %q (want one of %s)", ErrUnknownAlgorithm, alg, joinAlgorithms(Algorithms()))
}

// schemeOf returns the scheme a public key belongs to. A key type belongs to
// exactly one, which is what binds each key to one algorithm.
func schemeOf(pub crypto.PublicKey) (scheme, error) {
	for i := range schemes {
		if schemes[i].matches(pub) {
			return schemes[i], nil
		}
	}

	return scheme{}, fmt.Errorf("%w: no vetted algorithm uses a %T", ErrInvalidKey, pub)
}

// allowList returns the checked copy of a configured allow-list, or fallback
// when none is configured.
func allowList(configured, fallback []Algorithm) ([]Algorithm, error) {
	if len(configured) == 0 {
		return slices.Clone(fallback), nil
	}
	for _, alg := range configured {
		if _, err := schemeFor(alg); err != nil {
			return nil, err
		}
	}

	return slices.Clone(configured), nil
}

// joinAlgorithms is the comma-separated form ParseAlgorithms reads.
func joinAlgorithms(algs []Algorithm) string {
	names := make([]string, len(algs))
	for i, alg := range algs {
		names[i] = string(alg)
	}

	return strings.Join(names, ",")
}
