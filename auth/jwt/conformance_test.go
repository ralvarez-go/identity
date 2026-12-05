package jwt_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
)

// Every registered algorithm owes the same guarantees. The list is read from
// jwt.Algorithms, so adding one to it is enough to hold it to them.
func TestAlgorithmConformance(t *testing.T) {
	t.Parallel()
	for _, alg := range jwt.Algorithms() {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			signer := mustSigner(t, alg)
			t.Run("key", func(t *testing.T) {
				t.Parallel()
				conformKey(t, alg, signer)
			})
			t.Run("jwks", func(t *testing.T) {
				t.Parallel()
				conformJWKS(t, alg, signer)
			})
			t.Run("tokens", func(t *testing.T) {
				t.Parallel()
				conformTokens(t, alg, signer)
			})
		})
	}
}

// conformKey: a key is bound to its algorithm, identified by its thumbprint,
// survives its stored forms and never prints its private half.
func conformKey(t *testing.T, alg jwt.Algorithm, signer jwt.Signer) {
	t.Helper()
	if parsed, err := jwt.ParseAlgorithm(alg.String()); err != nil || parsed != alg {
		t.Fatalf("ParseAlgorithm = %q, %v", parsed, err)
	}
	public := signer.VerificationKey()
	derived, err := jwt.NewVerificationKey("", public.Key)
	if err != nil || derived.Algorithm != alg || derived.KID != signer.KID() || signer.Algorithm() != alg {
		t.Fatalf("a public key does not lead back to its algorithm and kid: %v, %v", derived.Algorithm, err)
	}
	if other := mustSigner(t, alg); other.KID() == signer.KID() {
		t.Error("two generated keys share a kid")
	}
	named, err := jwt.NewSigner("chosen", parsePKCS8(t, signer))
	if err != nil || named.KID() != "chosen" || named.Algorithm() != alg {
		t.Errorf("NewSigner with a kid = %v, %v", named, err)
	}
	private, err := signer.MarshalPEM()
	if err != nil {
		t.Fatalf("MarshalPEM: %v", err)
	}
	body := strings.Split(string(private), "\n")[1]
	for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
		if printed := fmt.Sprintf(verb, signer); strings.Contains(printed, body) || len(printed) > 120 {
			t.Errorf("%s prints key material", verb)
		}
	}
}

// conformJWKS: the published form reads back as the same key, under one
// algorithm, and a damaged one is refused.
func conformJWKS(t *testing.T, alg jwt.Algorithm, signer jwt.Signer) {
	t.Helper()
	set := jwt.NewVerificationJWKS(signer.VerificationKey())
	if len(set.Keys) != 1 || set.Keys[0].Alg != alg.String() || set.Keys[0].Use != "sig" || set.Keys[0].KTY == "" {
		t.Fatalf("jwks = %+v", set)
	}
	body, err := set.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	keys, err := jwt.ParseVerificationKeys(body)
	if err != nil || len(keys) != 1 || keys[0].Algorithm != alg || keys[0].KID != signer.KID() {
		t.Fatalf("ParseVerificationKeys = %v, %v", keys, err)
	}
	damaged := set.Keys[0]
	if damaged.X != "" {
		damaged.X = damaged.X[:8]
	}
	if damaged.Pub != "" {
		damaged.Pub = damaged.Pub[:8]
	}
	broken, err := jwt.JWKS{Keys: []jwt.JWK{damaged}}.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if _, err := jwt.ParseVerificationKeys(broken); !errors.Is(err, jwt.ErrInvalidKey) {
		t.Errorf("a truncated key: %v, want ErrInvalidKey", err)
	}
}

// conformTokens: a token verifies with its key under its algorithm and in no
// other circumstance.
func conformTokens(t *testing.T, alg jwt.Algorithm, signer jwt.Signer) {
	t.Helper()
	ctx := context.Background()
	raw := mustToken(t, mustIssuer(t, jwt.KeyedConfig{Signer: signer}))
	verify := func(key jwt.VerificationKey, accept []jwt.Algorithm, token string) error {
		verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
			Keys: jwt.NewStaticVerificationKeys(key), Accept: accept,
		})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		if _, err = verifier.ValidateAccess(ctx, token); err != nil {
			return fmt.Errorf("validate: %w", err)
		}

		return nil
	}
	only := []jwt.Algorithm{alg}
	if err := verify(signer.VerificationKey(), only, raw); err != nil {
		t.Fatalf("ValidateAccess: %v", err)
	}

	impostor := mustSigner(t, alg).VerificationKey()
	impostor.KID = signer.KID()
	dot := strings.LastIndex(raw, ".")
	signature, err := base64.RawURLEncoding.DecodeString(raw[dot+1:])
	if err != nil {
		t.Fatalf("signature: %v", err)
	}
	signature[0] ^= 1
	flipped := raw[:dot+1] + base64.RawURLEncoding.EncodeToString(signature)

	others := []jwt.Algorithm{}
	for _, other := range jwt.Algorithms() {
		if other != alg {
			others = append(others, other)
		}
	}
	for name, err := range map[string]error{
		"another key under the kid": verify(impostor, only, raw),
		"altered signature":         verify(signer.VerificationKey(), only, flipped),
		"no signature":              verify(signer.VerificationKey(), only, raw[:dot+1]),
		"algorithm not allowed":     verify(signer.VerificationKey(), others, raw),
	} {
		if !errors.Is(err, auth.ErrTokenInvalid) {
			t.Errorf("%s: %v, want ErrTokenInvalid", name, err)
		}
	}

	preflight, err := signer.PreflightToken()
	if err != nil {
		t.Fatalf("PreflightToken: %v", err)
	}
	if err := verify(signer.VerificationKey(), only, preflight); !errors.Is(err, auth.ErrTokenExpired) {
		t.Errorf("preflight token: %v, want ErrTokenExpired", err)
	}
}

// parsePKCS8 reads the private key of signer's PEM form.
func parsePKCS8(t *testing.T, signer jwt.Signer) crypto.Signer {
	t.Helper()
	data, err := signer.MarshalPEM()
	if err != nil {
		t.Fatalf("MarshalPEM: %v", err)
	}
	block, _ := pem.Decode(data)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	private, ok := parsed.(crypto.Signer)
	if !ok {
		t.Fatalf("a %T does not sign", parsed)
	}

	return private
}
