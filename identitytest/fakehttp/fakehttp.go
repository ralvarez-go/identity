// Package fakehttp is an in-process stand-in for the identity service, for
// tests of the service mode: an OAuth2 token endpoint, the published signing
// keys and the Connect procedures a client calls. It signs real EdDSA access
// tokens, so the client's local verification runs for real.
//
// It lives in its own module because it needs the published contracts and
// connectrpc.com/connect, which the identity module itself must not import.
package fakehttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	identityv1 "go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1"
	"go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1/identityv1connect"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
)

// Server is a running fake identity service.
type Server struct {
	issuer *jwt.KeyedIssuer
	// URL is the base URL to give the identity client.
	URL string
	// Audience is the application code the fake signs tokens for.
	Audience string
	// ClientID and ClientSecret are the service account the fake accepts.
	ClientID     string
	ClientSecret string

	mu         sync.Mutex
	loggedOut  []string
	down       atomic.Bool
	tokenCalls atomic.Int32
	patCalls   atomic.Int32
}

type authService struct {
	identityv1connect.UnimplementedAuthServiceHandler

	s *Server
}

type patService struct {
	identityv1connect.UnimplementedPATServiceHandler

	s *Server
}

type accessService struct {
	identityv1connect.UnimplementedAccessServiceHandler

	s *Server
}

type accountService struct {
	identityv1connect.UnimplementedAccountServiceHandler

	s *Server
}

// The account and credentials the fake knows. They are test values, not secrets.
const (
	// defaultAudience is the application code the fake signs tokens for unless
	// the caller sets Server.Audience.
	defaultAudience = "test-app"
	// defaultClientID and defaultClientSecret are the service account the fake
	// accepts unless the caller sets them on Server.
	defaultClientID     = "sa_test"
	defaultClientSecret = "test-secret"
	// UserID, Email and Password are the one user who can sign in.
	UserID   = "0b1c8f56-71a4-4f6e-9a39-3b0e9d1c1a01"
	Email    = "member@example.com"
	Password = "correct-horse-battery-staple"
	// Name is the user's display name.
	Name = "Member"
	// Refresh is the refresh token Login hands out and Refresh accepts once.
	Refresh = "refresh-1"
	// RotatedRefresh is what Refresh hands out.
	RotatedRefresh = "refresh-2"
	// PAT is a personal access token the fake accepts.
	PAT = "gym_valid"
	// ScopedPAT is UserID's personal access token narrowed to Permission.
	ScopedPAT = "gym_scoped"
	// AdminUserID holds the admin role; UserID holds none.
	AdminUserID = "0b1c8f56-71a4-4f6e-9a39-3b0e9d1c1a02"
	// AdminRole is the code of the admin role.
	AdminRole = "admin"
	// Permission is the one permission code UserID holds.
	Permission = "sessions:write"

	serviceToken = "service-token"
	// tokenLifetime is how long the service account's token is good for.
	tokenLifetime = time.Hour
)

// New starts a fake identity service for t.
func New(t *testing.T) *Server {
	t.Helper()

	key, err := jwt.GenerateKey()
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	s := &Server{
		Audience:     defaultAudience,
		ClientID:     defaultClientID,
		ClientSecret: defaultClientSecret,
	}
	issuer, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{
		Active: key, Audience: []string{s.Audience}, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("build issuer: %v", err)
	}
	s.issuer = issuer

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", s.token)
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		data, _ := issuer.JWKS().JSON()
		_, _ = w.Write(data)
	})
	mux.Handle(identityv1connect.NewAuthServiceHandler(authService{s: s}))
	mux.Handle(identityv1connect.NewPATServiceHandler(patService{s: s}))
	mux.Handle(identityv1connect.NewAccessServiceHandler(accessService{s: s}))
	mux.Handle(identityv1connect.NewAccountServiceHandler(accountService{s: s}))
	// Like the real service's listener it speaks HTTP/1.1 and cleartext HTTP/2, so
	// the client's default (gRPC over HTTP/2) and the Connect opt-out both reach it.
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	s.URL = srv.URL

	return s
}

// SetDown makes every procedure answer Unavailable, as a service that is
// running but cannot serve does; the token endpoint and the keys stay up.
func (s *Server) SetDown(down bool) {
	s.down.Store(down)
}

// AccessToken signs an access token for userID, as the service would after a
// sign-in.
func (s *Server) AccessToken(t *testing.T, userID string) string {
	t.Helper()

	token, err := s.issuer.IssueAccess(
		t.Context(),
		userID,
		auth.Claims{UserID: userID},
	)
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}

	return token.Raw
}

// OtherAudienceToken signs a token for another application, which the client
// must reject.
func (s *Server) OtherAudienceToken(t *testing.T) string {
	t.Helper()

	token, err := s.issuer.IssueServiceAccess(t.Context(), "sa_other", []string{"another-app"})
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	return token.Raw
}

// LoggedOut lists the refresh tokens Logout received.
func (s *Server) LoggedOut() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.loggedOut...)
}

// PATCalls counts AuthenticatePAT requests that reached the fake.
func (s *Server) PATCalls() int {
	return int(s.patCalls.Load())
}

// TokenCalls counts requests to the token endpoint.
func (s *Server) TokenCalls() int {
	return int(s.tokenCalls.Load())
}

// token is the OAuth2 client_credentials endpoint.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.tokenCalls.Add(1)
	id, secret, ok := r.BasicAuth()
	if !ok || id != s.ClientID || secret != s.ClientSecret {
		http.Error(w, "invalid_client", http.StatusUnauthorized)

		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": serviceToken, "token_type": "Bearer", "expires_in": int(tokenLifetime.Seconds()),
	})
}

// gate rejects a call that lacks the service account's token, and every call
// while the fake is down.
func (s *Server) gate(h http.Header) error {
	if h.Get("Authorization") != "Bearer "+serviceToken {
		return connect.NewError(connect.CodeUnauthenticated, nil)
	}
	if s.down.Load() {
		return connect.NewError(connect.CodeUnavailable, nil)
	}

	return nil
}

func (a authService) Login(
	ctx context.Context, req *connect.Request[identityv1.LoginRequest],
) (*connect.Response[identityv1.LoginResponse], error) {
	if err := a.s.gate(req.Header()); err != nil {
		return nil, err
	}
	if req.Msg.GetEmail() != Email || req.Msg.GetPassword() != Password {
		return nil, connect.NewError(connect.CodeUnauthenticated, nil)
	}

	token, err := a.s.issuer.IssueAccess(
		ctx, UserID, auth.Claims{UserID: UserID},
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&identityv1.LoginResponse{Result: &identityv1.AuthResult{
		Tokens: &identityv1.TokenPair{AccessToken: token.Raw, RefreshToken: Refresh},
		User:   &identityv1.User{Id: UserID, Email: Email, Name: Name},
	}}), nil
}

func (a authService) Refresh(
	ctx context.Context, req *connect.Request[identityv1.RefreshRequest],
) (*connect.Response[identityv1.RefreshResponse], error) {
	if err := a.s.gate(req.Header()); err != nil {
		return nil, err
	}
	if req.Msg.GetRefreshToken() != Refresh {
		return nil, connect.NewError(connect.CodeUnauthenticated, nil)
	}

	token, err := a.s.issuer.IssueAccess(
		ctx, UserID, auth.Claims{UserID: UserID},
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&identityv1.RefreshResponse{
		Tokens: &identityv1.TokenPair{AccessToken: token.Raw, RefreshToken: RotatedRefresh},
	}), nil
}

func (a authService) Logout(
	_ context.Context, req *connect.Request[identityv1.LogoutRequest],
) (*connect.Response[identityv1.LogoutResponse], error) {
	if err := a.s.gate(req.Header()); err != nil {
		return nil, err
	}
	a.s.mu.Lock()
	a.s.loggedOut = append(a.s.loggedOut, req.Msg.GetRefreshToken())
	a.s.mu.Unlock()

	return connect.NewResponse(&identityv1.LogoutResponse{}), nil
}

func (p patService) AuthenticatePAT(
	_ context.Context, req *connect.Request[identityv1.AuthenticatePATRequest],
) (*connect.Response[identityv1.AuthenticatePATResponse], error) {
	if err := p.s.gate(req.Header()); err != nil {
		return nil, err
	}
	p.s.patCalls.Add(1)
	claims := &identityv1.Claims{UserId: UserID, Subject: UserID}
	switch req.Msg.GetRawToken() {
	case PAT:
	case ScopedPAT:
		claims.Scopes = []string{Permission}
	default:
		return nil, connect.NewError(connect.CodeUnauthenticated, nil)
	}

	return connect.NewResponse(&identityv1.AuthenticatePATResponse{Claims: claims}), nil
}

func (a accessService) GetUserPermissions(
	_ context.Context, req *connect.Request[identityv1.GetUserPermissionsRequest],
) (*connect.Response[identityv1.GetUserPermissionsResponse], error) {
	if err := a.s.gate(req.Header()); err != nil {
		return nil, err
	}
	if req.Msg.GetUserId() != UserID {
		return connect.NewResponse(&identityv1.GetUserPermissionsResponse{}), nil
	}

	return connect.NewResponse(&identityv1.GetUserPermissionsResponse{PermissionCodes: []string{Permission}}), nil
}

func (a accessService) ListUserRoles(
	_ context.Context, req *connect.Request[identityv1.ListUserRolesRequest],
) (*connect.Response[identityv1.ListUserRolesResponse], error) {
	if err := a.s.gate(req.Header()); err != nil {
		return nil, err
	}
	if req.Msg.GetUserId() != AdminUserID {
		return connect.NewResponse(&identityv1.ListUserRolesResponse{}), nil
	}

	return connect.NewResponse(&identityv1.ListUserRolesResponse{
		Roles: []*identityv1.Role{{Id: "r1", Code: AdminRole, Name: "Administrator"}},
	}), nil
}

func (a accountService) GetUser(
	_ context.Context, req *connect.Request[identityv1.GetUserRequest],
) (*connect.Response[identityv1.GetUserResponse], error) {
	if err := a.s.gate(req.Header()); err != nil {
		return nil, err
	}

	return connect.NewResponse(&identityv1.GetUserResponse{
		User: &identityv1.User{Id: req.Msg.GetId(), Email: Email, Name: Name},
	}), nil
}
