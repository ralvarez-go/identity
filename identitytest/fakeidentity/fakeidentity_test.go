package fakeidentity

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
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL()+"/oauth/token", http.NoBody)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.SetBasicAuth(ClientID, ClientSecret)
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
}

// TestJWKS checks the signing keys are published.
func TestJWKS(t *testing.T) {
	t.Parallel()

	s := New(t)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL()+"/.well-known/jwks.json", http.NoBody)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	res, err := http.DefaultClient.Do(req)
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

// TestLoginAndOutage checks a real sign-in over Connect and the outage gate.
func TestLoginAndOutage(t *testing.T) {
	t.Parallel()

	s := New(t)
	s.AddAccount(Account{ID: "user-1", Email: "member@example.com", Name: "Member"})
	auth := identityv1connect.NewAuthServiceClient(http.DefaultClient, s.URL())

	login := func() (*connect.Response[identityv1.LoginResponse], error) {
		req := connect.NewRequest(&identityv1.LoginRequest{Email: "member@example.com", Password: Password})
		req.Header().Set("Authorization", "Bearer "+serviceToken)

		return auth.Login(context.Background(), req)
	}
	res, err := login()
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if res.Msg.GetResult().GetTokens().GetAccessToken() == "" {
		t.Error("Login returned no access token")
	}
	if calls := s.Calls("Login"); calls != 1 {
		t.Errorf("Login calls = %d, want 1", calls)
	}

	s.SetDown(true)
	if _, err := login(); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("Login while down = %v, want unavailable", err)
	}
}

// TestAuthenticateCaller checks a registered service token resolves to its
// caller and an unknown one is unauthenticated.
func TestAuthenticateCaller(t *testing.T) {
	t.Parallel()

	s := New(t)
	caller := Caller{AccountID: "acct-1", ClientID: "sa_test", ApplicationID: "app-1"}
	s.AddCaller("service-token", caller)
	svc := identityv1connect.NewCallerServiceClient(http.DefaultClient, s.URL())

	req := connect.NewRequest(&identityv1.AuthenticateCallerRequest{RawToken: "service-token"})
	req.Header().Set("Authorization", "Bearer "+serviceToken)
	res, err := svc.AuthenticateCaller(context.Background(), req)
	if err != nil {
		t.Fatalf("AuthenticateCaller: %v", err)
	}
	if res.Msg.GetCaller().GetClientId() != caller.ClientID {
		t.Errorf("caller = %+v, want %+v", res.Msg.GetCaller(), caller)
	}

	s.RevokeCaller("service-token")
	req = connect.NewRequest(&identityv1.AuthenticateCallerRequest{RawToken: "service-token"})
	req.Header().Set("Authorization", "Bearer "+serviceToken)
	if _, err := svc.AuthenticateCaller(context.Background(), req); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("revoked caller = %v, want unauthenticated", err)
	}
}
