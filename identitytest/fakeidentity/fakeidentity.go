// Package fakeidentity is an in-process stand-in for the identity service: the
// OAuth token endpoint, the JWKS endpoint and the Connect services a client
// calls, served over httptest. Tests point the application's service mode at
// URL and drive the accounts, tokens and outages through the Server's methods.
//
// It lives in its own module because it needs the published contracts and
// connectrpc.com/connect, which the identity module itself must not import.
package fakeidentity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"

	identityv1 "go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1"
	"go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1/identityv1connect"
)

const (
	// Audience is the application code the fake mints access tokens for.
	Audience = "test-app"
	// ClientID and ClientSecret are the service account the fake accepts.
	ClientID     = "sa_test"
	ClientSecret = "test-secret"
	// Password is the one password every fake account signs in with.
	Password = "correct horse battery"
	// UserReadPermission is the base permission every account holds unless
	// BasePermissions is changed.
	UserReadPermission = "user:read"

	serviceToken  = "fake-service-token"
	accessTTL     = 15 * time.Minute
	tokenLifetime = time.Hour
	refreshTTL    = time.Hour
)

// Account is a user in the fake service.
type Account struct {
	// CreatedAt orders the account list; the fake assigns an increasing time
	// when it is zero.
	CreatedAt time.Time
	ID        string
	Email     string
	Name      string
	// Password is what the account signs in with; empty means the fake's
	// Password.
	Password string
	// Roles are the role codes the account holds ("admin").
	Roles []string
	// Suspended accounts cannot sign in.
	Suspended bool
}

// Server is the fake identity service.
type Server struct {
	issuer *jwt.KeyedIssuer
	http   *httptest.Server

	accounts   map[string]Account   // by id
	pats       map[string]string    // raw token -> user id
	patScopes  map[string][]string  // raw token -> permission scopes
	callers    map[string]Caller    // raw service token -> caller
	patRecords map[string]patRecord // by token id
	refresh    map[string]string    // refresh token -> user id
	calls      map[string]int
	loggedOut  []string // access token ids sent to Logout, empty ones included

	// BasePermissions are the permission codes every account holds, on top of
	// "<role>:all" for each role.
	BasePermissions []string
	created         int // accounts added, for the creation order

	mu   sync.Mutex
	down bool
}

// password is the password the account signs in with.
func (a Account) password() string {
	if a.Password == "" {
		return Password
	}

	return a.Password
}

// New starts the fake. It is shut down with the test.
func New(tb testing.TB) *Server {
	tb.Helper()

	key, err := jwt.GenerateKey()
	if err != nil {
		tb.Fatalf("fakeidentity: generate key: %v", err)
	}
	issuer, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{
		Active: key, Audience: []string{Audience}, AccessTTL: accessTTL, RefreshTTL: refreshTTL,
	})
	if err != nil {
		tb.Fatalf("fakeidentity: issuer: %v", err)
	}

	s := &Server{
		issuer:          issuer,
		accounts:        map[string]Account{},
		pats:            map[string]string{},
		patScopes:       map[string][]string{},
		callers:         map[string]Caller{},
		patRecords:      map[string]patRecord{},
		refresh:         map[string]string{},
		calls:           map[string]int{},
		BasePermissions: []string{UserReadPermission},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", s.token)
	mux.HandleFunc("/.well-known/jwks.json", s.jwks)
	mux.Handle(identityv1connect.NewAuthServiceHandler(authService{s: s}))
	mux.Handle(identityv1connect.NewAccountServiceHandler(accountService{s: s}))
	mux.Handle(identityv1connect.NewAccessServiceHandler(accessService{s: s}))
	mux.Handle(identityv1connect.NewPATServiceHandler(patService{s: s}))
	mux.Handle(identityv1connect.NewCallerServiceHandler(callerService{s: s}))
	// Like the real service's listener it speaks HTTP/1.1 and cleartext HTTP/2, so the client's default
	// (gRPC over HTTP/2) and the Connect opt-out both reach it.
	s.http = httptest.NewUnstartedServer(s.gate(mux))
	s.http.Config.Protocols = new(http.Protocols)
	s.http.Config.Protocols.SetHTTP1(true)
	s.http.Config.Protocols.SetUnencryptedHTTP2(true)
	s.http.Start()
	tb.Cleanup(s.http.Close)

	return s
}

// URL is the service's base URL.
func (s *Server) URL() string {
	return s.http.URL
}

// AddAccount registers an account; the id and the fake password are fixed by
// the caller and Password respectively.
func (s *Server) AddAccount(a Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.CreatedAt.IsZero() {
		if existing, ok := s.accounts[a.ID]; ok {
			a.CreatedAt = existing.CreatedAt
		} else {
			s.created++
			a.CreatedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(s.created) * time.Second)
		}
	}
	s.accounts[a.ID] = a
}

// AddPAT registers a personal access token for a user.
func (s *Server) AddPAT(raw, userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pats[raw] = userID
}

// AddScopedPAT registers a personal access token narrowed to permission codes.
func (s *Server) AddScopedPAT(raw, userID string, codes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pats[raw] = userID
	s.patScopes[raw] = codes
}

// SetDown makes every call to the service (not the key set) fail like an
// internal error, the way an outage or a deploy looks to the client.
func (s *Server) SetDown(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = down
}

// Calls reports how many times the named RPC (such as "Login") was answered.
func (s *Server) Calls(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.calls[name]
}

// LoggedOutAccessTokenIDs lists the access token id of every Logout the fake
// answered, in order; an empty entry is a logout that carried only a refresh
// token.
func (s *Server) LoggedOutAccessTokenIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.loggedOut...)
}

// AccessToken mints a user access token the way the service would: EdDSA, for
// the application's audience.
func (s *Server) AccessToken(tb testing.TB, userID string) string {
	tb.Helper()

	token, err := s.issuer.IssueAccess(
		context.Background(),
		userID,
		auth.Claims{UserID: userID},
	)
	if err != nil {
		tb.Fatalf("fakeidentity: issue access token: %v", err)
	}

	return token.Raw
}

// gate fails every Connect call while the service is down; the token and key
// endpoints stay up, since a deploy usually keeps serving keys from cache.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		down := s.down
		s.mu.Unlock()
		if down && r.URL.Path != "/oauth/token" && r.URL.Path != "/.well-known/jwks.json" {
			http.Error(w, "down", http.StatusServiceUnavailable)

			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)

		return
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if id == "" {
		id, secret, _ = r.BasicAuth()
	}
	if id != ClientID || secret != ClientSecret {
		http.Error(w, "invalid_client", http.StatusUnauthorized)

		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": serviceToken, "token_type": "Bearer", "expires_in": int(tokenLifetime / time.Second),
	})
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	data, err := s.issuer.JWKS().JSON()
	if err != nil {
		http.Error(w, "jwks", http.StatusInternalServerError)

		return
	}
	_, _ = w.Write(data)
}

func (s *Server) count(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[name]++
}

// authorized rejects a call that does not carry the service account's token.
func authorized(h http.Header) error {
	if h.Get("Authorization") != "Bearer "+serviceToken {
		return rpcError(connect.CodeUnauthenticated, nil)
	}

	return nil
}

// rpcError is the Connect status a fake procedure answers. The status is what
// a client maps, so the cause is carried, not wrapped further.
func rpcError(code connect.Code, cause error) error {
	return connect.NewError(code, cause) //nolint:wrapcheck // the Connect status is the answer
}

func (s *Server) byEmail(email string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.accounts {
		if a.Email == email {
			return a, true
		}
	}

	return Account{}, false
}

func (s *Server) byID(id string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[id]

	return a, ok
}

func (a Account) proto() *identityv1.User {
	status := identityv1.UserStatus_USER_STATUS_ACTIVE
	if a.Suspended {
		status = identityv1.UserStatus_USER_STATUS_SUSPENDED
	}

	return &identityv1.User{
		Id: a.ID, Email: a.Email, Name: a.Name, Status: status, CreatedAt: timestamppb.New(a.CreatedAt),
	}
}
