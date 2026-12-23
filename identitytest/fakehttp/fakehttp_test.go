package fakehttp

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"connectrpc.com/connect"

	identityv1 "go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1"
	"go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1/identityv1connect"
)

// TestTokenEndpoint checks the OAuth2 client_credentials answer and that a
// wrong secret is refused.
func TestTokenEndpoint(t *testing.T) {
	t.Parallel()

	s := New(t)
	req, err := http.NewRequest(http.MethodPost, s.URL+"/oauth/token", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.SetBasicAuth(s.ClientID, s.ClientSecret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	defer res.Body.Close()

	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.AccessToken == "" || body.TokenType != "Bearer" {
		t.Errorf("token = %+v, want a bearer token", body)
	}

	bad, err := http.NewRequest(http.MethodPost, s.URL+"/oauth/token", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	bad.SetBasicAuth(s.ClientID, "wrong")
	badRes, err := http.DefaultClient.Do(bad)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	defer badRes.Body.Close()
	if badRes.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", badRes.StatusCode)
	}
}

// TestJWKS checks the signing keys are published.
func TestJWKS(t *testing.T) {
	t.Parallel()

	s := New(t)
	res, err := http.Get(s.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatalf("jwks: %v", err)
	}
	defer res.Body.Close()

	var body struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Keys) == 0 {
		t.Error("jwks has no keys")
	}
}

// TestConnectProcedures checks the gate: no service token is unauthenticated,
// a valid one reaches Login, and a down server is unavailable.
func TestConnectProcedures(t *testing.T) {
	t.Parallel()

	s := New(t)
	client := identityv1connect.NewAuthServiceClient(http.DefaultClient, s.URL)

	req := connect.NewRequest(&identityv1.LoginRequest{Email: Email, Password: Password})
	if _, err := client.Login(context.Background(), req); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("Login without a token = %v, want unauthenticated", err)
	}

	req = connect.NewRequest(&identityv1.LoginRequest{Email: Email, Password: Password})
	req.Header().Set("Authorization", "Bearer "+serviceToken)
	if _, err := client.Login(context.Background(), req); err != nil {
		t.Fatalf("Login with a token: %v", err)
	}

	s.SetDown(true)
	req = connect.NewRequest(&identityv1.LoginRequest{Email: Email, Password: Password})
	req.Header().Set("Authorization", "Bearer "+serviceToken)
	if _, err := client.Login(context.Background(), req); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("Login while down = %v, want unavailable", err)
	}
}
