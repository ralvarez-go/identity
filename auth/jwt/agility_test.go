package jwt_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
)

const agilityIssuer = "https://id.example.test"

func mustSigner(tb testing.TB, alg jwt.Algorithm) jwt.Signer {
	tb.Helper()
	signer, err := jwt.GenerateSigner(alg)
	if err != nil {
		tb.Fatalf("GenerateSigner(%s): %v", alg, err)
	}

	return signer
}

func mustIssuer(tb testing.TB, cfg jwt.KeyedConfig) *jwt.KeyedIssuer {
	tb.Helper()
	cfg.Issuer, cfg.AccessTTL, cfg.RefreshTTL = agilityIssuer, time.Minute, time.Hour
	issuer, err := jwt.NewKeyedIssuer(cfg)
	if err != nil {
		tb.Fatalf("NewKeyedIssuer: %v", err)
	}

	return issuer
}

func mustToken(tb testing.TB, issuer *jwt.KeyedIssuer) string {
	tb.Helper()
	token, err := issuer.IssueAccess(context.Background(), "subject", auth.Claims{UserID: "user"})
	if err != nil {
		tb.Fatalf("IssueAccess: %v", err)
	}

	return token.Raw
}

// jwksVerifier builds a verifier that learns its keys from issuer's JWKS over
// HTTP, as a consumer deployment does.
func jwksVerifier(t *testing.T, issuer *jwt.KeyedIssuer, accept string) *jwt.Verifier {
	t.Helper()
	body, err := issuer.JWKS().JSON()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	client, err := jwt.NewJWKSClient(jwt.JWKSClientConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("NewJWKSClient: %v", err)
	}
	algorithms, err := jwt.ParseAlgorithms(accept)
	if err != nil {
		t.Fatalf("ParseAlgorithms(%q): %v", accept, err)
	}
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{Keys: client, Issuer: agilityIssuer, Accept: algorithms})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	return verifier
}

// A migration from one algorithm to another, in the order of ADR 0012: both are
// published and accepted, the issuer switches, the old one is removed.
func TestAlgorithmMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	old, next := mustSigner(t, jwt.AlgorithmEdDSA), mustSigner(t, jwt.AlgorithmMLDSA65)

	before := mustIssuer(t, jwt.KeyedConfig{Signer: old, Published: []jwt.VerificationKey{next.VerificationKey()}})
	after := mustIssuer(t, jwt.KeyedConfig{Signer: next, Published: []jwt.VerificationKey{old.VerificationKey()}})
	done := mustIssuer(t, jwt.KeyedConfig{Signer: next})
	oldToken, newToken := mustToken(t, before), mustToken(t, after)

	for name, issuer := range map[string]*jwt.KeyedIssuer{"before": before, "after": after} {
		verifier := jwksVerifier(t, issuer, "EdDSA,ML-DSA-65")
		for _, raw := range []string{oldToken, newToken} {
			if _, err := verifier.ValidateAccess(ctx, raw); err != nil {
				t.Errorf("%s: verifier accepting both: %v", name, err)
			}
			if _, err := issuer.ValidateAccess(ctx, raw); err != nil {
				t.Errorf("%s: issuer: %v", name, err)
			}
		}
	}

	// A verifier that was not told about the new algorithm refuses it, even
	// though the JWKS publishes the key; the old tokens keep working.
	unready := jwksVerifier(t, after, "")
	if _, err := unready.ValidateAccess(ctx, newToken); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("default allow-list took ML-DSA: %v", err)
	}
	if _, err := unready.ValidateAccess(ctx, oldToken); err != nil {
		t.Errorf("default allow-list, old token: %v", err)
	}

	// Once the old algorithm is removed its tokens are refused.
	last := jwksVerifier(t, done, "ML-DSA-65")
	if _, err := last.ValidateAccess(ctx, newToken); err != nil {
		t.Errorf("new only: %v", err)
	}
	if _, err := last.ValidateAccess(ctx, oldToken); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("removed algorithm accepted: %v", err)
	}
	if _, err := done.ValidateAccess(ctx, oldToken); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Errorf("issuer accepted a removed key: %v", err)
	}
}

// The allow-list refuses a token even when the key that signed it is at hand.
func TestAllowListOverridesKeySet(t *testing.T) {
	t.Parallel()
	signer := mustSigner(t, jwt.AlgorithmMLDSA44)
	raw := mustToken(t, mustIssuer(t, jwt.KeyedConfig{Signer: signer}))
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys:   jwt.NewStaticVerificationKeys(signer.VerificationKey()),
		Accept: []jwt.Algorithm{jwt.AlgorithmMLDSA65},
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := verifier.ValidateAccess(context.Background(), raw); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Fatalf("got %v, want ErrTokenInvalid", err)
	}
}

// A key is bound to its algorithm: a header claiming another allowed one with the
// same kid is refused.
func TestHeaderCannotMoveAKeyToAnotherAlgorithm(t *testing.T) {
	t.Parallel()
	signer := mustSigner(t, jwt.AlgorithmEdDSA)
	raw := mustToken(t, mustIssuer(t, jwt.KeyedConfig{Signer: signer}))
	bound := signer.VerificationKey()
	bound.Algorithm = jwt.AlgorithmMLDSA44
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys: jwt.NewStaticVerificationKeys(bound), Accept: jwt.Algorithms(),
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if _, err := verifier.ValidateAccess(context.Background(), raw); !errors.Is(err, auth.ErrTokenInvalid) {
		t.Fatalf("got %v, want ErrTokenInvalid", err)
	}

	parts := strings.Split(raw, ".")
	for _, alg := range []string{"ML-DSA-44", "HS256", "none", "ML-DSA-87"} {
		header := base64.RawURLEncoding.EncodeToString(
			[]byte(`{"alg":"` + alg + `","kid":"` + signer.KID() + `","typ":"JWT"}`))
		forged := header + "." + parts[1] + "." + parts[2]
		all := jwksVerifier(t, mustIssuer(t, jwt.KeyedConfig{Signer: signer}), "EdDSA,ML-DSA-44,ML-DSA-65")
		if _, err := all.ValidateAccess(context.Background(), forged); !errors.Is(err, auth.ErrTokenInvalid) {
			t.Errorf("alg %s: got %v, want ErrTokenInvalid", alg, err)
		}
	}
}

func TestKeyedConfigRefusesAmbiguousOrUnlistedKeys(t *testing.T) {
	t.Parallel()
	ed, ml := mustSigner(t, jwt.AlgorithmEdDSA), mustSigner(t, jwt.AlgorithmMLDSA65)
	legacy, err := jwt.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	clash := ml.VerificationKey()
	clash.KID = ed.KID()
	mislabeled := ml.VerificationKey()
	mislabeled.Algorithm = jwt.AlgorithmMLDSA44

	for name, tc := range map[string]struct { //nolint:govet // a test table reads better than it packs
		cfg  jwt.KeyedConfig
		want error
	}{
		"no key":             {jwt.KeyedConfig{}, jwt.ErrNoSigningKey},
		"both signers":       {jwt.KeyedConfig{Signer: ed, Active: legacy}, jwt.ErrInvalidKey},
		"active not listed":  {jwt.KeyedConfig{Signer: ml, Accept: []jwt.Algorithm{"EdDSA"}}, jwt.ErrAlgorithmNotAllowed},
		"retired not listed": {jwt.KeyedConfig{Signer: ml, Retired: []jwt.PublicKey{legacy.Public()}, Accept: []jwt.Algorithm{"ML-DSA-65"}}, jwt.ErrAlgorithmNotAllowed},
		"unknown in list":    {jwt.KeyedConfig{Signer: ed, Accept: []jwt.Algorithm{"EdDSA", "RS256"}}, jwt.ErrUnknownAlgorithm},
		"one kid two keys":   {jwt.KeyedConfig{Signer: ed, Published: []jwt.VerificationKey{clash}}, jwt.ErrInvalidKey},
		"wrong label":        {jwt.KeyedConfig{Signer: ed, Published: []jwt.VerificationKey{mislabeled}}, jwt.ErrInvalidKey},
	} {
		if _, err := jwt.NewKeyedIssuer(tc.cfg); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}

	if _, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys: jwt.StaticKeys{}, Accept: []jwt.Algorithm{"none"},
	}); !errors.Is(err, jwt.ErrUnknownAlgorithm) {
		t.Errorf("verifier: got %v, want ErrUnknownAlgorithm", err)
	}
}

// The legacy configuration keeps its behavior and its wire form.
func TestLegacyConfigIsEdDSAOnly(t *testing.T) {
	t.Parallel()
	key, err := jwt.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	issuer := mustIssuer(t, jwt.KeyedConfig{Active: key})
	if got := issuer.AcceptedAlgorithms(); !slices.Equal(got, []jwt.Algorithm{jwt.AlgorithmEdDSA}) {
		t.Errorf("accepted %v", got)
	}
	body, err := issuer.JWKS().JSON()
	if err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	want := `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` +
		base64.RawURLEncoding.EncodeToString(key.Public().Key) +
		`","kid":"` + key.KID + `","use":"sig","alg":"EdDSA"}]}`
	if string(body) != want {
		t.Errorf("jwks = %s, want %s", body, want)
	}
}

func TestParseAlgorithms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		list string
		want []jwt.Algorithm
	}{
		{"", nil},
		{"EdDSA", []jwt.Algorithm{jwt.AlgorithmEdDSA}},
		{" ML-DSA-65 , EdDSA,ML-DSA-65 ", []jwt.Algorithm{jwt.AlgorithmMLDSA65, jwt.AlgorithmEdDSA}},
	} {
		got, err := jwt.ParseAlgorithms(tc.list)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("ParseAlgorithms(%q) = %v, %v; want %v", tc.list, got, err, tc.want)
		}
	}
	for _, list := range []string{"eddsa", "EdDSA,", "HS256", "none", "ML-DSA-87"} {
		if _, err := jwt.ParseAlgorithms(list); !errors.Is(err, jwt.ErrUnknownAlgorithm) {
			t.Errorf("ParseAlgorithms(%q): %v, want ErrUnknownAlgorithm", list, err)
		}
	}
	var alg jwt.Algorithm
	if err := alg.UnmarshalText([]byte("ML-DSA-44")); err != nil || alg != jwt.AlgorithmMLDSA44 {
		t.Errorf("UnmarshalText = %q, %v", alg, err)
	}
}
