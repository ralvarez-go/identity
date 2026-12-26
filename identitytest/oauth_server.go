package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/oauth"
	"go.ralva.dev/identity/v3/oauth/cimd"
	oauthmemory "go.ralva.dev/identity/v3/oauth/memory"
)

const (
	defaultOAuthIssuer = "https://id.example.test"
	defaultOAuthTTL    = 15 * time.Minute
)

// OAuthApps is an in-memory fake oauth.ApplicationLookup keyed by application ID.
type OAuthApps map[string]oauth.Application

// OAuthAccount is a fake user entry for OAuthUsers.
type OAuthAccount struct {
	UserID   string
	Password string
	TOTPCode string
}

// OAuthUsers is an in-memory fake oauth.UserAuthenticator supporting password
// checks and an optional TOTP second factor.
type OAuthUsers struct {
	accounts map[string]OAuthAccount
	preAuth  map[string]OAuthAccount
	mu       sync.Mutex
	seq      int
}

// OAuthAccessTokenSigner implements oauth.AccessTokenSigner using jwt.Signer.
type OAuthAccessTokenSigner struct {
	Now    func() time.Time
	Signer jwt.Signer
	Issuer string
	TTL    time.Duration
}

// OAuthServerOption customizes NewOAuthServer.
type OAuthServerOption func(*oauthServerOptions)

type oauthServerOptions struct {
	cimd       oauth.ClientResolver
	issuer     string
	refreshTTL time.Duration
	accessTTL  time.Duration
}

// OAuthServer wires oauth.Service over oauthmemory.Store with test fakes and an
// http.Handler exposing discovery, JWKS and /oauth/token for consumer tests.
type OAuthServer struct {
	Service *oauth.Service
	Store   *oauthmemory.Store
	Apps    OAuthApps
	Users   *OAuthUsers
	Signer  jwt.Signer
	Issuer  string
}

// GetPlatform implements oauth.ApplicationLookup.
func (a OAuthApps) GetPlatform(_ context.Context, id string) (oauth.Application, error) {
	app, ok := a[id]
	if !ok {
		return oauth.Application{}, oauth.ErrNotFound
	}

	return app, nil
}

// NewOAuthUsers returns an empty fake authenticator.
func NewOAuthUsers() *OAuthUsers {
	return &OAuthUsers{
		accounts: make(map[string]OAuthAccount),
		preAuth:  make(map[string]OAuthAccount),
	}
}

// Add registers or replaces a fake user account by email.
func (u *OAuthUsers) Add(email, userID, password, totpCode string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.accounts[strings.ToLower(strings.TrimSpace(email))] = OAuthAccount{
		UserID:   userID,
		Password: password,
		TOTPCode: totpCode,
	}
}

// Authenticate implements oauth.UserAuthenticator.
func (u *OAuthUsers) Authenticate(
	_ context.Context, _ oauth.Application, email, password, preAuth, totpCode, _ string,
) (oauth.AuthResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if preAuth != "" {
		acc, ok := u.preAuth[preAuth]
		if !ok || totpCode != acc.TOTPCode {
			return oauth.AuthResult{}, errors.New("identitytest: invalid second factor code")
		}
		delete(u.preAuth, preAuth)

		return oauth.AuthResult{
			UserID:   acc.UserID,
			AuthTime: time.Now().UTC().Truncate(time.Second),
		}, nil
	}

	acc, ok := u.accounts[strings.ToLower(strings.TrimSpace(email))]
	if !ok || acc.Password != password {
		return oauth.AuthResult{}, errors.New("identitytest: invalid credentials")
	}
	if acc.TOTPCode != "" {
		u.seq++
		token := fmt.Sprintf("pre-%d", u.seq)
		u.preAuth[token] = acc

		return oauth.AuthResult{NeedsTwoFA: true, PreAuthToken: token}, nil
	}

	return oauth.AuthResult{
		UserID:   acc.UserID,
		AuthTime: time.Now().UTC().Truncate(time.Second),
	}, nil
}

// SignAccess implements oauth.AccessTokenSigner.
func (s OAuthAccessTokenSigner) SignAccess(
	userID, appCode, resource string, scopes []string, authTime time.Time,
) (string, time.Duration, error) {
	ttl := s.TTL
	if ttl <= 0 {
		ttl = defaultOAuthTTL
	}
	aud := make([]string, 0, 2)
	if appCode != "" {
		aud = append(aud, appCode)
	}
	if resource != "" && resource != appCode {
		aud = append(aud, resource)
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	raw, err := s.Signer.SignOAuthAccess(jwt.OAuthAccessInput{
		AuthTime: authTime,
		Now:      now,
		Audience: aud,
		UserID:   userID,
		Issuer:   s.Issuer,
		Scope:    strings.Join(scopes, " "),
		TTL:      ttl,
	})
	if err != nil {
		return "", 0, fmt.Errorf("identitytest: sign oauth access: %w", err)
	}

	return raw, ttl, nil
}

// WithOAuthIssuer sets the issuer and public URL advertised by the test OAuth server.
func WithOAuthIssuer(issuer string) OAuthServerOption {
	return func(o *oauthServerOptions) {
		o.issuer = issuer
	}
}

// WithOAuthCIMD sets the CIMD resolver used by the test OAuth server.
func WithOAuthCIMD(resolver oauth.ClientResolver) OAuthServerOption {
	return func(o *oauthServerOptions) {
		o.cimd = resolver
	}
}

// NewOAuthServer constructs an isolated in-memory OAuth 2.1 authorization server
// for consumer tests with no database or external identity service.
func NewOAuthServer(tb testing.TB, opts ...OAuthServerOption) *OAuthServer {
	tb.Helper()

	cfg := oauthServerOptions{
		issuer:    defaultOAuthIssuer,
		accessTTL: defaultOAuthTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	signer, err := jwt.GenerateSigner(jwt.AlgorithmEdDSA)
	if err != nil {
		tb.Fatalf("identitytest: generate oauth signer: %v", err)
	}
	store := oauthmemory.New()
	apps := OAuthApps{}
	users := NewOAuthUsers()
	resolver := cfg.cimd
	if resolver == nil {
		resolver = cimd.New(cimd.Config{})
	}
	svc, err := oauth.NewService(oauth.Config{
		Store:      store,
		Apps:       apps,
		Users:      users,
		Signer:     OAuthAccessTokenSigner{Signer: signer, Issuer: cfg.issuer, TTL: cfg.accessTTL},
		CIMD:       resolver,
		Issuer:     cfg.issuer,
		PublicURL:  cfg.issuer,
		RefreshTTL: cfg.refreshTTL,
	})
	if err != nil {
		tb.Fatalf("identitytest: new oauth service: %v", err)
	}

	return &OAuthServer{
		Service: svc,
		Store:   store,
		Apps:    apps,
		Users:   users,
		Signer:  signer,
		Issuer:  cfg.issuer,
	}
}

// Handler returns an http.Handler serving RFC 8414/OIDC discovery metadata,
// JWKS, and the /oauth/token endpoint for authorization_code and refresh_token.
func (s *OAuthServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+oauth.PathAuthorizationServerMetadata, s.handleMetadata)
	mux.HandleFunc("GET "+oauth.PathOpenIDConfiguration, s.handleMetadata)
	mux.HandleFunc("GET "+oauth.PathJWKS, s.handleJWKS)
	mux.HandleFunc("POST "+oauth.PathToken, s.handleToken)

	return mux
}

// Verifier returns a jwt.Verifier configured with this server's public key and issuer.
func (s *OAuthServer) Verifier(audience ...string) (*jwt.Verifier, error) {
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys:     jwt.NewStaticVerificationKeys(s.Signer.VerificationKey()),
		Issuer:   s.Issuer,
		Audience: slices.Clone(audience),
	})
	if err != nil {
		return nil, fmt.Errorf("identitytest: oauth verifier: %w", err)
	}

	return verifier, nil
}

func (s *OAuthServer) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Service.Metadata(s.Issuer))
}

func (s *OAuthServer) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	body, err := jwt.NewVerificationJWKS(s.Signer.VerificationKey()).JSON()
	if err != nil {
		http.Error(w, "jwks unavailable", http.StatusInternalServerError)

		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	_, _ = w.Write(body)
}

func (s *OAuthServer) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthJSONError(w, &oauth.Error{
			Status:      http.StatusBadRequest,
			Code:        oauth.ErrorCodeInvalidRequest,
			Description: "malformed form body",
		})

		return
	}
	clientID, clientSecret, ok := r.BasicAuth()
	if !ok {
		clientID = r.PostForm.Get("client_id")
		clientSecret = r.PostForm.Get("client_secret")
	}

	var (
		res oauth.TokenResult
		err error
	)
	switch r.PostForm.Get("grant_type") {
	case oauth.GrantAuthorizationCode:
		res, err = s.Service.ExchangeCode(
			r.Context(),
			clientID,
			clientSecret,
			r.PostForm.Get("code"),
			r.PostForm.Get("redirect_uri"),
			r.PostForm.Get("code_verifier"),
			r.PostForm.Get("resource"),
		)
	case oauth.GrantRefreshToken:
		res, err = s.Service.ExchangeRefresh(
			r.Context(),
			clientID,
			clientSecret,
			r.PostForm.Get("refresh_token"),
			r.PostForm.Get("resource"),
			r.PostForm.Get("scope"),
		)
	default:
		writeOAuthJSONError(w, &oauth.Error{
			Status:      http.StatusBadRequest,
			Code:        oauth.ErrorCodeUnsupportedGrantType,
			Description: "unsupported grant_type",
		})

		return
	}
	if err != nil {
		writeOAuthJSONError(w, err)

		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(res) //nolint:gosec // OAuth2 token endpoint response by protocol
}

func writeOAuthJSONError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if oerr, ok := errors.AsType[*oauth.Error](err); ok {
		w.WriteHeader(oerr.Status)
		_ = json.NewEncoder(w).Encode(oerr)

		return
	}
	w.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": oauth.ErrorCodeServerError})
}
