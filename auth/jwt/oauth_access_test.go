package jwt_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/scope"
)

func TestValidateAccessAcceptsOAuth21ClientIDLessToken(t *testing.T) {
	t.Parallel()

	key, err := jwt.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{
		Active: key, Audience: []string{"app-one"}, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys: jwt.StaticKeys{key.KID: key.Public().Key}, Audience: []string{"app-one"},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := scope.WithApplication(context.Background(), "app-id-1", "app-one")
	valid := signRawOAuthJWT(t, key, map[string]any{
		"sub":   "u-1",
		"uid":   "u-1",
		"aud":   []string{"app-one", "https://app-one.example.test"},
		"scope": "api offline_access",
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(time.Minute).Unix(),
	})

	claims, err := verifier.ValidateAccess(ctx, valid)
	if err != nil {
		t.Fatalf("Verifier.ValidateAccess(valid): %v", err)
	}
	if claims.UserID != "u-1" {
		t.Fatalf("claims.UserID = %q, want u-1", claims.UserID)
	}
	if _, err := issuer.ValidateAccess(ctx, valid); err != nil {
		t.Fatalf("KeyedIssuer.ValidateAccess(valid): %v", err)
	}

	// ValidateAccessForApplication stays strict for service tokens.
	_, err = verifier.ValidateAccessForApplication(ctx, valid, "app-one", "app-id-1")
	if !errors.Is(err, auth.ErrApplicationMismatch) {
		t.Fatalf("ValidateAccessForApplication = %v, want ErrApplicationMismatch", err)
	}

	cases := []struct {
		claims map[string]any
		name   string
	}{
		{
			name: "missing scope refused",
			claims: map[string]any{
				"sub": "u-1", "uid": "u-1", "aud": []string{"app-one"},
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			},
		},
		{
			name: "wrong audience refused",
			claims: map[string]any{
				"sub": "u-1", "uid": "u-1", "aud": []string{"other-app"}, "scope": "api",
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			},
		},
		{
			name: "wrong client_id refused even with scope",
			claims: map[string]any{
				"sub": "u-1", "uid": "u-1", "client_id": "other-id", "aud": []string{"app-one"}, "scope": "api",
				"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			raw := signRawOAuthJWT(t, key, tc.claims)
			if _, err := verifier.ValidateAccess(ctx, raw); !errors.Is(err, auth.ErrApplicationMismatch) {
				t.Fatalf("Verifier.ValidateAccess(%s) = %v, want ErrApplicationMismatch", tc.name, err)
			}
			if _, err := issuer.ValidateAccess(ctx, raw); !errors.Is(err, auth.ErrApplicationMismatch) {
				t.Fatalf("KeyedIssuer.ValidateAccess(%s) = %v, want ErrApplicationMismatch", tc.name, err)
			}
		})
	}
}

func TestIsCompactJWT(t *testing.T) {
	t.Parallel()

	if !jwt.IsCompactJWT("a.b.c") {
		t.Fatal("want true for 3-segment token")
	}
	for _, raw := range []string{"", "pat_opaque", "a.b", "a.b.c.d"} {
		if jwt.IsCompactJWT(raw) {
			t.Fatalf("IsCompactJWT(%q) = true, want false", raw)
		}
	}
}

func signRawOAuthJWT(t *testing.T, key jwt.SigningKey, claims map[string]any) string {
	t.Helper()

	header, err := json.Marshal(map[string]any{"alg": "EdDSA", "kid": key.KID, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(key.Private, []byte(input))

	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
