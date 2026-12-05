package jwt_test

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	gojwt "github.com/golang-jwt/jwt/v5"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/scope"
)

// cookieLimit is the size browsers cap one cookie at, name and attributes
// included.
const cookieLimit = 4096

// rfcVector is one example of RFC 9964 appendix A.1.
type rfcVector struct {
	Priv string          `json:"priv"`
	JWS  string          `json:"jws"`
	JWK  json.RawMessage `json:"jwk"`
}

func rfcVectors(t *testing.T) map[jwt.Algorithm]rfcVector {
	t.Helper()
	data, err := os.ReadFile("testdata/rfc9964_jose.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var list []rfcVector
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	out := map[jwt.Algorithm]rfcVector{}
	for _, v := range list {
		var head jwt.JWK
		if err := json.Unmarshal(v.JWK, &head); err != nil {
			t.Fatalf("parse jwk: %v", err)
		}
		out[jwt.Algorithm(head.Alg)] = v
	}

	return out
}

// The published examples of RFC 9964 verify, their keys and thumbprints are read
// as the RFC writes them, and a signature made from the RFC seed verifies with
// the RFC public key.
func TestMLDSAAgainstRFC9964(t *testing.T) {
	t.Parallel()
	vectors := rfcVectors(t)
	for alg, params := range map[jwt.Algorithm]mldsa.Parameters{
		jwt.AlgorithmMLDSA44: mldsa.MLDSA44(),
		jwt.AlgorithmMLDSA65: mldsa.MLDSA65(),
	} {
		v, ok := vectors[alg]
		if !ok {
			t.Fatalf("no %s vector", alg)
		}
		keys, err := jwt.ParseVerificationKeys([]byte(`{"keys":[` + string(v.JWK) + `]}`))
		if err != nil || len(keys) != 1 || keys[0].Algorithm != alg {
			t.Fatalf("%s: ParseVerificationKeys = %v, %v", alg, keys, err)
		}
		public := keys[0]

		thumb, err := jwt.NewVerificationKey("", public.Key)
		if err != nil || thumb.KID != public.KID {
			t.Errorf("%s: thumbprint %q, RFC kid %q (%v)", alg, thumb.KID, public.KID, err)
		}

		method := gojwt.GetSigningMethod(alg.String())
		signed := v.JWS[:strings.LastIndex(v.JWS, ".")]
		signature, err := base64.RawURLEncoding.DecodeString(v.JWS[len(signed)+1:])
		if err != nil {
			t.Fatalf("%s: signature: %v", alg, err)
		}
		if err := method.Verify(signed, signature, public.Key); err != nil {
			t.Errorf("%s: RFC example does not verify: %v", alg, err)
		}
		if err := method.Verify(signed+"x", signature, public.Key); err == nil {
			t.Errorf("%s: altered example verifies", alg)
		}

		seed, err := hex.DecodeString(v.Priv)
		if err != nil {
			t.Fatalf("%s: seed: %v", alg, err)
		}
		private, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			t.Fatalf("%s: private key: %v", alg, err)
		}
		if !private.PublicKey().Equal(public.Key) {
			t.Errorf("%s: seed does not give the RFC public key", alg)
		}
		ours, err := method.Sign(signed, private)
		if err != nil {
			t.Fatalf("%s: sign: %v", alg, err)
		}
		if err := method.Verify(signed, ours, public.Key); err != nil {
			t.Errorf("%s: our signature does not verify: %v", alg, err)
		}
		if len(ours) != params.SignatureSize() || len(ours) != len(signature) {
			t.Errorf("%s: signature of %d bytes, RFC %d", alg, len(ours), len(signature))
		}
	}
}

// Both halves of a key survive the PEM forms a deployment stores them in.
func TestSignerPEMRoundTrip(t *testing.T) {
	t.Parallel()
	for _, alg := range jwt.Algorithms() {
		signer := mustSigner(t, alg)
		private, err := signer.MarshalPEM()
		if err != nil {
			t.Fatalf("%s: MarshalPEM: %v", alg, err)
		}
		read, err := jwt.ParseSignerPEM(private)
		if err != nil || read.Algorithm() != alg || read.KID() != signer.KID() {
			t.Fatalf("%s: ParseSignerPEM = %v, %v", alg, read, err)
		}
		public, err := signer.VerificationKey().MarshalPEM()
		if err != nil {
			t.Fatalf("%s: public MarshalPEM: %v", alg, err)
		}
		key, err := jwt.ParsePublicKeyPEM(public)
		if err != nil || key.Algorithm != alg || key.KID != signer.KID() {
			t.Fatalf("%s: ParsePublicKeyPEM = %v, %v", alg, key, err)
		}
	}
}

// fullToken issues a token with every claim a user token carries, so the size
// recorded is the size a deployment sends.
func fullToken(ctx context.Context, tb testing.TB, issuer *jwt.KeyedIssuer) string {
	tb.Helper()
	token, err := issuer.IssueAccess(ctx, uuid.NewV7().String(), auth.Claims{
		UserID: uuid.NewV7().String(), AuthTime: time.Now(),
	})
	if err != nil {
		tb.Fatalf("IssueAccess: %v", err)
	}

	return token.Raw
}

func applicationContext() context.Context {
	return scope.WithApplication(
		scope.WithPool(context.Background(), uuid.NewV7().String()), uuid.NewV7().String(), "application-code")
}

// The sizes the design records: ML-DSA-44 still fits a cookie, ML-DSA-65 does
// not. A change here changes which transports can carry a token.
func TestTokenSizes(t *testing.T) {
	t.Parallel()
	ctx := applicationContext()
	for alg, bounds := range map[jwt.Algorithm]struct{ low, high int }{
		jwt.AlgorithmEdDSA:   {300, 700},
		jwt.AlgorithmMLDSA44: {3500, cookieLimit - 200},
		jwt.AlgorithmMLDSA65: {cookieLimit, 5100},
	} {
		issuer := mustIssuer(t, jwt.KeyedConfig{Signer: mustSigner(t, alg)})
		raw := fullToken(ctx, t, issuer)
		body, err := issuer.JWKS().JSON()
		if err != nil {
			t.Fatalf("%s: JWKS: %v", alg, err)
		}
		t.Logf("%s: token %d bytes, signature %d, jwks with one key %d",
			alg, len(raw), len(raw)-strings.LastIndex(raw, ".")-1, len(body))
		if len(raw) < bounds.low || len(raw) > bounds.high {
			t.Errorf("%s: token of %d bytes, want %d to %d", alg, len(raw), bounds.low, bounds.high)
		}
		if _, err := issuer.ValidateAccess(ctx, raw); err != nil {
			t.Errorf("%s: ValidateAccess: %v", alg, err)
		}
	}
}

func BenchmarkIssueAccess(b *testing.B) {
	ctx := applicationContext()
	for _, alg := range jwt.Algorithms() {
		issuer := mustIssuer(b, jwt.KeyedConfig{Signer: mustSigner(b, alg)})
		b.Run(alg.String(), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				fullToken(ctx, b, issuer)
			}
		})
	}
}

func BenchmarkValidateAccess(b *testing.B) {
	ctx := applicationContext()
	for _, alg := range jwt.Algorithms() {
		issuer := mustIssuer(b, jwt.KeyedConfig{Signer: mustSigner(b, alg)})
		raw := fullToken(ctx, b, issuer)
		b.Run(alg.String(), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := issuer.ValidateAccess(ctx, raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
