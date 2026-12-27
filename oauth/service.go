package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.ralva.dev/lib/errkind"
)

const (
	authCodeTTL        = 5 * time.Minute
	authCodeBytes      = 32
	refreshTokenBytes  = 32
	clientSecretBytes  = 32
	familyIDBytes      = 16
	defaultRefreshDays = 30
)

var defaultScopes = []string{ScopeMCP, ScopeMCPRead, ScopeMCPWrite, ScopeOfflineAccess}

// ApplicationLookup resolves applications by ID for OAuth scope binding.
type ApplicationLookup interface {
	GetPlatform(ctx context.Context, id string) (Application, error)
}

// UserAuthenticator verifies end-user credentials (and optional 2FA) within an
// application's pool scope.
type UserAuthenticator interface {
	Authenticate(
		ctx context.Context, app Application, email, password, preAuth, totpCode, ip string,
	) (AuthResult, error)
}

// AccessTokenSigner mints a signed OAuth access token for the user, application
// code and RFC 8707 resource, returning the token and its lifetime.
type AccessTokenSigner interface {
	SignAccess(
		userID, appCode, resource string, scopes []string, authTime time.Time,
	) (raw string, ttl time.Duration, err error)
}

// ClientResolver resolves a Client ID Metadata Document into a public client.
type ClientResolver interface {
	Fetch(ctx context.Context, clientID string) (Client, error)
}

// AuthResult is the outcome of UserAuthenticator.Authenticate.
type AuthResult struct {
	AuthTime     time.Time
	UserID       string
	PreAuthToken string
	NeedsTwoFA   bool
}

// Config configures Service.
type Config struct {
	Store       Store
	Apps        ApplicationLookup
	Users       UserAuthenticator
	Signer      AccessTokenSigner
	CIMD        ClientResolver
	Now         func() time.Time
	Issuer      string
	PublicURL   string
	DefaultList []string
	RefreshTTL  time.Duration
}

// Service implements MCP-focused OAuth 2.1 authorization code + PKCE, rotating
// refresh tokens, RFC 8414 discovery, RFC 8707 resource binding, and CIMD.
type Service struct {
	store      Store
	apps       ApplicationLookup
	users      UserAuthenticator
	signer     AccessTokenSigner
	cimd       ClientResolver
	now        func() time.Time
	issuer     string
	publicURL  string
	scopes     []string
	refreshTTL time.Duration
}

// NewService constructs a Service from cfg.
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Apps == nil || cfg.Signer == nil {
		return nil, errors.New("oauth: store, apps, and signer are required")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	cimd := cfg.CIMD
	refreshTTL := cfg.RefreshTTL
	if refreshTTL <= 0 {
		refreshTTL = defaultRefreshDays * 24 * time.Hour
	}
	publicURL := strings.TrimRight(cfg.PublicURL, "/")
	if publicURL == "" {
		publicURL = strings.TrimRight(cfg.Issuer, "/")
	}
	scopes := cfg.DefaultList
	if len(scopes) == 0 {
		scopes = defaultScopes
	}

	return &Service{
		store:      cfg.Store,
		apps:       cfg.Apps,
		users:      cfg.Users,
		signer:     cfg.Signer,
		cimd:       cimd,
		now:        now,
		issuer:     strings.TrimRight(cfg.Issuer, "/"),
		publicURL:  publicURL,
		refreshTTL: refreshTTL,
		scopes:     scopes,
	}, nil
}

// Metadata returns RFC 8414 Authorization Server Metadata for baseURL (or the
// configured PublicURL when baseURL is empty).
func (s *Service) Metadata(baseURL string) Metadata {
	base := strings.TrimRight(s.publicURL, "/")
	if base == "" {
		base = strings.TrimRight(baseURL, "/")
	}
	iss := s.issuer
	if iss == "" {
		iss = base
	}

	return Metadata{
		Issuer:                            iss,
		AuthorizationEndpoint:             base + PathAuthorize,
		TokenEndpoint:                     base + PathToken,
		RevocationEndpoint:                base + PathRevoke,
		JWKSURI:                           base + PathJWKS,
		ResponseTypesSupported:            []string{ResponseTypeCode},
		GrantTypesSupported:               []string{GrantAuthorizationCode, GrantRefreshToken, GrantClientCredentials},
		CodeChallengeMethodsSupported:     []string{CodeChallengeS256},
		TokenEndpointAuthMethodsSupported: []string{AuthMethodBasic, AuthMethodPost, AuthMethodNone},
		ScopesSupported:                   slices.Clone(s.scopes),
		AuthorizationResponseIssParameterSupported: true,
		ClientIDMetadataDocumentSupported:          true,
	}
}

// UpsertResource registers or updates a protected MCP resource mapping.
func (s *Service) UpsertResource(ctx context.Context, res Resource) error {
	res.URI = normalizeResourceURI(res.URI)
	if res.URI == "" || res.ApplicationID == "" {
		err := errkind.New(errkind.KindInvalid, errors.New("resource URI and application_id are required"))
		return fmt.Errorf("oauth: upsert resource: %w", err)
	}
	if res.CreatedAt.IsZero() {
		res.CreatedAt = s.now().UTC()
	}

	if err := s.store.UpsertResource(ctx, res); err != nil {
		return fmt.Errorf("oauth: upsert resource: %w", err)
	}

	return nil
}

// UpsertClient registers or updates a pre-registered OAuth client. If
// confidential is true and client.SecretHash is empty, a new secret is
// generated and returned once.
func (s *Service) UpsertClient(ctx context.Context, client Client, confidential bool) (string, error) {
	if client.ID == "" || client.ApplicationID == "" || len(client.RedirectURIs) == 0 {
		err := errkind.New(errkind.KindInvalid, errors.New("client_id, application_id, and redirect_uris are required"))
		return "", fmt.Errorf("oauth: upsert client: %w", err)
	}
	var plain string
	if confidential && client.SecretHash == "" {
		raw, err := RandomToken(clientSecretBytes)
		if err != nil {
			return "", err
		}
		plain = "ocsk_" + raw
		client.SecretHash = HashToken(plain)
	}
	if client.CreatedAt.IsZero() {
		client.CreatedAt = s.now().UTC()
	}

	if err := s.store.UpsertClient(ctx, client); err != nil {
		return "", fmt.Errorf("oauth: upsert client: %w", err)
	}

	return plain, nil
}

// ListResources returns all registered MCP resources.
func (s *Service) ListResources(ctx context.Context) ([]Resource, error) {
	items, err := s.store.ListResources(ctx)
	if err != nil {
		return nil, fmt.Errorf("oauth: list resources: %w", err)
	}

	return items, nil
}

// ListClients returns all pre-registered OAuth clients.
func (s *Service) ListClients(ctx context.Context) ([]Client, error) {
	items, err := s.store.ListClients(ctx)
	if err != nil {
		return nil, fmt.Errorf("oauth: list clients: %w", err)
	}

	return items, nil
}

// PruneExpired removes authorization codes and refresh tokens expired before
// cutoff.
func (s *Service) PruneExpired(ctx context.Context, cutoff time.Time) error {
	if err := s.store.PruneExpired(ctx, cutoff); err != nil {
		return fmt.Errorf("oauth: prune expired: %w", err)
	}

	return nil
}

// ValidateAuthorize resolves the client, redirect_uri, PKCE S256 challenge,
// RFC 8707 resource, and requested scopes. Errors before redirect_uri/client
// verification MUST be displayed to the user rather than redirected.
func (s *Service) ValidateAuthorize(ctx context.Context, req AuthorizeRequest) (ResolvedAuthorize, error) {
	if req.ClientID == "" || req.RedirectURI == "" {
		return ResolvedAuthorize{}, invalidRequest("client_id and redirect_uri are required")
	}
	client, err := s.resolveClient(ctx, req.ClientID)
	if err != nil {
		return ResolvedAuthorize{}, err
	}
	if !slices.Contains(client.RedirectURIs, req.RedirectURI) {
		return ResolvedAuthorize{}, invalidRequest("redirect_uri is not registered for this client")
	}
	if req.ResponseType != ResponseTypeCode {
		return ResolvedAuthorize{}, invalidRequest("response_type must be code")
	}
	if req.CodeChallenge == "" || req.CodeChallengeMethod != CodeChallengeS256 {
		return ResolvedAuthorize{}, invalidRequest("PKCE S256 code_challenge is required")
	}

	res, app, err := s.resolveAuthorizeTarget(ctx, client, req.Resource)
	if err != nil {
		return ResolvedAuthorize{}, err
	}

	scopes, err := negotiateScopes(req.Scope, client, res)
	if err != nil {
		return ResolvedAuthorize{}, err
	}

	return ResolvedAuthorize{
		Client:          client,
		ApplicationID:   app.ID,
		ApplicationCode: app.Code,
		ApplicationName: app.Name,
		PoolID:          app.PoolID,
		RequireMember:   app.RequireMembership,
		RedirectURI:     req.RedirectURI,
		Resource:        res.URI,
		Scopes:          scopes,
		State:           req.State,
		CodeChallenge:   req.CodeChallenge,
	}, nil
}

// AuthenticateAndCheckConsent authenticates the user against authz's
// application and checks whether prior consent already covers the scopes.
func (s *Service) AuthenticateAndCheckConsent(
	ctx context.Context, authz ResolvedAuthorize, email, password, preAuth, totpCode, ip string,
) (LoginOutcome, error) {
	if s.users == nil {
		return LoginOutcome{}, serverError("user authentication is unavailable")
	}

	app := Application{
		ID:                authz.ApplicationID,
		Code:              authz.ApplicationCode,
		Name:              authz.ApplicationName,
		PoolID:            authz.PoolID,
		RequireMembership: authz.RequireMember,
	}
	res, err := s.users.Authenticate(ctx, app, email, password, preAuth, totpCode, ip)
	if err != nil {
		return LoginOutcome{}, fmt.Errorf("oauth: authenticate user: %w", err)
	}
	if res.NeedsTwoFA {
		return LoginOutcome{NeedsTwoFA: true, PreAuthToken: res.PreAuthToken}, nil
	}

	existing, err := s.store.GetConsent(ctx, res.UserID, authz.Client.ID, authz.ApplicationID)
	if err == nil && coversScopes(existing.Scopes, authz.Scopes) {
		redir, err := s.ApproveAndIssueCode(ctx, authz, res.UserID, res.AuthTime, false)
		if err != nil {
			return LoginOutcome{}, err
		}

		return LoginOutcome{UserID: res.UserID, AuthTime: res.AuthTime, RedirectURL: redir}, nil
	}

	return LoginOutcome{
		UserID:       res.UserID,
		AuthTime:     res.AuthTime,
		NeedsConsent: true,
	}, nil
}

// ApproveAndIssueCode optionally persists consent, creates a single-use PKCE
// code, and builds the redirect URI with code, state, and RFC 9207 iss.
func (s *Service) ApproveAndIssueCode(
	ctx context.Context, authz ResolvedAuthorize, userID string, authTime time.Time, saveConsent bool,
) (string, error) {
	now := s.now().UTC()
	if saveConsent {
		err := s.store.SaveConsent(ctx, Consent{
			UserID:        userID,
			ClientID:      authz.Client.ID,
			ApplicationID: authz.ApplicationID,
			Scopes:        authz.Scopes,
			GrantedAt:     now,
		})
		if err != nil {
			return "", fmt.Errorf("oauth: save consent: %w", err)
		}
	}

	rawCode, err := RandomToken(authCodeBytes)
	if err != nil {
		return "", err
	}
	err = s.store.CreateAuthCode(ctx, AuthCode{
		CodeHash:            HashToken(rawCode),
		ClientID:            authz.Client.ID,
		ApplicationID:       authz.ApplicationID,
		UserID:              userID,
		RedirectURI:         authz.RedirectURI,
		Resource:            authz.Resource,
		Scopes:              authz.Scopes,
		CodeChallenge:       authz.CodeChallenge,
		CodeChallengeMethod: CodeChallengeS256,
		AuthTime:            authTime,
		ExpiresAt:           now.Add(authCodeTTL),
	})
	if err != nil {
		return "", fmt.Errorf("oauth: create auth code: %w", err)
	}

	return s.successRedirect(authz.RedirectURI, rawCode, authz.State), nil
}

// DenyRedirect builds an access_denied redirect back to the validated
// redirect_uri with RFC 9207 iss.
func (s *Service) DenyRedirect(authz ResolvedAuthorize) string {
	return s.errorRedirect(authz.RedirectURI, ErrorCodeAccessDenied, "user denied access", authz.State)
}

// ExchangeCode redeems an authorization_code with PKCE and RFC 8707 checks.
// An optional DeviceInfo is stored on the issued refresh token.
func (s *Service) ExchangeCode(
	ctx context.Context, clientID, clientSecret, code, redirectURI, codeVerifier, resource string,
	device ...DeviceInfo,
) (TokenResult, error) {
	client, err := s.authenticateClient(ctx, clientID, clientSecret)
	if err != nil {
		return TokenResult{}, err
	}
	if code == "" || redirectURI == "" || codeVerifier == "" {
		return TokenResult{}, invalidRequest("code, redirect_uri, and code_verifier are required")
	}

	stored, err := s.store.ConsumeAuthCode(ctx, HashToken(code), s.now().UTC())
	if err != nil {
		return TokenResult{}, invalidGrant("authorization code is invalid, expired, or already used")
	}
	if stored.ClientID != client.ID || stored.RedirectURI != redirectURI {
		return TokenResult{}, invalidGrant("authorization code client or redirect_uri mismatch")
	}
	if !VerifyS256(codeVerifier, stored.CodeChallenge) {
		return TokenResult{}, invalidGrant("invalid PKCE code_verifier")
	}
	if resource != "" && normalizeResourceURI(resource) != stored.Resource {
		return TokenResult{}, invalidTarget("resource does not match the authorization request")
	}

	return s.issueTokenPair(
		ctx,
		client.ID,
		stored.ApplicationID,
		stored.UserID,
		stored.Resource,
		stored.Scopes,
		stored.AuthTime,
		"",
		deviceOf(device),
	)
}

// ExchangeRefresh rotates a refresh token and mints a fresh access token.
// An optional DeviceInfo updates the grant's last-used device.
func (s *Service) ExchangeRefresh(
	ctx context.Context, clientID, clientSecret, refreshToken, resource, requestedScope string,
	device ...DeviceInfo,
) (TokenResult, error) {
	client, err := s.authenticateClient(ctx, clientID, clientSecret)
	if err != nil {
		return TokenResult{}, err
	}
	if refreshToken == "" {
		return TokenResult{}, invalidRequest("refresh_token is required")
	}

	return s.rotateAndIssue(ctx, client.ID, refreshToken, resource, requestedScope, deviceOf(device))
}

// ListUserGrants returns the user's live OAuth grants (one per refresh-token
// family), newest first, with client and application display names resolved
// where available.
func (s *Service) ListUserGrants(ctx context.Context, userID string) ([]Grant, error) {
	rows, err := s.store.ListUserGrants(ctx, userID, s.now().UTC())
	if err != nil {
		return nil, fmt.Errorf("oauth: list user grants: %w", err)
	}
	out := make([]Grant, 0, len(rows))
	for _, tok := range rows {
		out = append(out, s.grantFromToken(ctx, tok))
	}

	return out, nil
}

// RevokeUserGrant ends one of the user's live OAuth grants by revoking its whole
// refresh-token family. A grant that is unknown, expired, revoked, or owned by
// another user is ErrNotFound.
func (s *Service) RevokeUserGrant(ctx context.Context, userID, familyID string) error {
	if strings.TrimSpace(familyID) == "" {
		return invalidRequest("family_id is required")
	}
	if err := s.store.RevokeUserGrantFamily(ctx, userID, familyID, s.now().UTC()); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}

		return serverError("grant revocation failed")
	}

	return nil
}

// ListUserConsents returns the user's remembered OAuth consents, newest first,
// with client and application names resolved where available.
func (s *Service) ListUserConsents(ctx context.Context, userID string) ([]ConsentView, error) {
	consents, err := s.store.ListUserConsents(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("oauth: list user consents: %w", err)
	}
	out := make([]ConsentView, 0, len(consents))
	for _, consent := range consents {
		view := ConsentView{
			GrantedAt:       consent.GrantedAt,
			ClientID:        consent.ClientID,
			ClientName:      consent.ClientID,
			ApplicationID:   consent.ApplicationID,
			ApplicationName: consent.ApplicationID,
			Scopes:          slices.Clone(consent.Scopes),
		}
		if client, err := s.store.GetClient(ctx, consent.ClientID); err == nil {
			if client.Name != "" {
				view.ClientName = client.Name
			}
			if view.ApplicationID == "" {
				view.ApplicationID = client.ApplicationID
			}
		}
		if app, err := s.apps.GetPlatform(ctx, view.ApplicationID); err == nil {
			view.ApplicationCode = app.Code
			if app.Name != "" {
				view.ApplicationName = app.Name
			}
		}
		out = append(out, view)
	}

	return out, nil
}

// RevokeUserConsent forgets the consent remembered for client and application.
// It is idempotent: forgetting a consent that does not exist is not an error.
func (s *Service) RevokeUserConsent(ctx context.Context, userID, clientID, appID string) error {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(appID) == "" {
		return invalidRequest("client_id and application_id are required")
	}
	if err := s.store.DeleteConsent(ctx, userID, clientID, appID); err != nil {
		return serverError("consent revocation failed")
	}

	return nil
}

// RevokeAllUserGrants ends every live OAuth grant of the user.
func (s *Service) RevokeAllUserGrants(ctx context.Context, userID string) error {
	if err := s.store.RevokeAllUserGrants(ctx, userID, s.now().UTC()); err != nil {
		return serverError("grant revocation failed")
	}

	return nil
}

// ListGrantsByApplications lists live OAuth grants bound to any of appIDs,
// newest first, for the operator console's pool session view.
func (s *Service) ListGrantsByApplications(ctx context.Context, appIDs []string) ([]Grant, error) {
	if len(appIDs) == 0 {
		return []Grant{}, nil
	}
	rows, err := s.store.ListGrantsByApplications(ctx, appIDs, s.now().UTC())
	if err != nil {
		return nil, fmt.Errorf("oauth: list grants by applications: %w", err)
	}
	out := make([]Grant, 0, len(rows))
	for _, tok := range rows {
		out = append(out, s.grantFromToken(ctx, tok))
	}

	return out, nil
}

// RevokeGrantInApplications ends one live OAuth grant bound to any of appIDs,
// returning the family's user id. Unknown or out-of-scope families are
// ErrNotFound.
func (s *Service) RevokeGrantInApplications(ctx context.Context, appIDs []string, familyID string) (string, error) {
	if strings.TrimSpace(familyID) == "" {
		return "", invalidRequest("family_id is required")
	}
	if len(appIDs) == 0 {
		return "", ErrNotFound
	}
	userID, err := s.store.RevokeGrantFamilyInApplications(ctx, appIDs, familyID, s.now().UTC())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", ErrNotFound
		}

		return "", serverError("grant revocation failed")
	}

	return userID, nil
}

// RevokeGrantsByApplications ends every live OAuth grant bound to any of appIDs
// and returns how many families ended.
func (s *Service) RevokeGrantsByApplications(ctx context.Context, appIDs []string) (int, error) {
	if len(appIDs) == 0 {
		return 0, nil
	}
	n, err := s.store.RevokeGrantsByApplications(ctx, appIDs, s.now().UTC())
	if err != nil {
		return 0, serverError("grant revocation failed")
	}

	return n, nil
}

func (s *Service) grantFromToken(ctx context.Context, tok RefreshToken) Grant {
	grant := Grant{
		CreatedAt:       tok.CreatedAt,
		LastUsedAt:      tok.LastUsedAt,
		ExpiresAt:       tok.ExpiresAt,
		AuthTime:        tok.AuthTime,
		FamilyID:        tok.FamilyID,
		UserID:          tok.UserID,
		ClientID:        tok.ClientID,
		ClientName:      tok.ClientID,
		ApplicationID:   tok.ApplicationID,
		ApplicationName: tok.ApplicationID,
		Resource:        tok.Resource,
		UserAgent:       tok.UserAgent,
		IP:              tok.IP,
		Scopes:          slices.Clone(tok.Scopes),
	}
	if client, err := s.store.GetClient(ctx, tok.ClientID); err == nil {
		if client.Name != "" {
			grant.ClientName = client.Name
		}
		if grant.ApplicationID == "" {
			grant.ApplicationID = client.ApplicationID
		}
	}
	if app, err := s.apps.GetPlatform(ctx, grant.ApplicationID); err == nil {
		grant.ApplicationCode = app.Code
		if app.Name != "" {
			grant.ApplicationName = app.Name
		}
	}

	return grant
}

// Revoke revokes a refresh token (and its rotation family) owned by the
// authenticated client per RFC 7009. Unknown, expired, already-revoked, or
// foreign tokens succeed without revealing token existence.
func (s *Service) Revoke(ctx context.Context, clientID, clientSecret, rawToken string) error {
	client, err := s.authenticateClient(ctx, clientID, clientSecret)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(rawToken)
	if trimmed == "" {
		return nil
	}
	if err := s.store.RevokeRefreshToken(ctx, client.ID, HashToken(trimmed), s.now().UTC()); err != nil {
		return serverError("token revocation failed")
	}

	return nil
}

func (s *Service) rotateAndIssue(
	ctx context.Context, clientID, rawRefresh, resource, requestedScope string, device DeviceInfo,
) (TokenResult, error) {
	now := s.now().UTC()
	nextRaw, err := RandomToken(refreshTokenBytes)
	if err != nil {
		return TokenResult{}, err
	}

	nextRecord := RefreshToken{
		TokenHash:  HashToken(nextRaw),
		ExpiresAt:  now.Add(s.refreshTTL),
		LastUsedAt: now,
		UserAgent:  device.UserAgent,
		IP:         device.IP,
	}
	prev, err := s.store.RotateRefreshToken(ctx, HashToken(rawRefresh), nextRecord, now)
	if err != nil {
		return TokenResult{}, invalidGrant("refresh token is invalid, expired, or revoked")
	}
	if prev.ClientID != clientID {
		return TokenResult{}, invalidGrant("refresh token does not belong to this client")
	}

	targetResource := prev.Resource
	if resource != "" {
		norm := normalizeResourceURI(resource)
		if norm != prev.Resource {
			return TokenResult{}, invalidTarget("resource does not match the granted token")
		}
		targetResource = norm
	}

	scopes := prev.Scopes
	if requestedScope != "" {
		reqScopes := strings.Fields(requestedScope)
		if !coversScopes(prev.Scopes, reqScopes) {
			return TokenResult{}, invalidScope("requested scope exceeds granted scopes")
		}
		scopes = reqScopes
	}

	app, err := s.apps.GetPlatform(ctx, prev.ApplicationID)
	if err != nil {
		return TokenResult{}, serverError("application lookup failed")
	}
	access, ttl, err := s.signer.SignAccess(prev.UserID, app.Code, targetResource, scopes, prev.AuthTime)
	if err != nil {
		return TokenResult{}, serverError("token signing failed")
	}

	return TokenResult{
		AccessToken:  access,
		TokenType:    TokenTypeBearer,
		ExpiresIn:    int64(ttl.Seconds()),
		RefreshToken: nextRaw,
		Scope:        strings.Join(scopes, " "),
	}, nil
}

func (s *Service) issueTokenPair(
	ctx context.Context, clientID, appID, userID, resource string, scopes []string, authTime time.Time,
	familyID string, device DeviceInfo,
) (TokenResult, error) {
	app, err := s.apps.GetPlatform(ctx, appID)
	if err != nil {
		return TokenResult{}, serverError("application lookup failed")
	}
	access, ttl, err := s.signer.SignAccess(userID, app.Code, resource, scopes, authTime)
	if err != nil {
		return TokenResult{}, serverError("token signing failed")
	}

	rawRefresh, err := RandomToken(refreshTokenBytes)
	if err != nil {
		return TokenResult{}, err
	}
	if familyID == "" {
		familyID, err = RandomToken(familyIDBytes)
		if err != nil {
			return TokenResult{}, err
		}
	}
	now := s.now().UTC()
	err = s.store.CreateRefreshToken(ctx, RefreshToken{
		CreatedAt:     now,
		LastUsedAt:    now,
		ExpiresAt:     now.Add(s.refreshTTL),
		AuthTime:      authTime,
		TokenHash:     HashToken(rawRefresh),
		FamilyID:      familyID,
		ClientID:      clientID,
		ApplicationID: appID,
		UserID:        userID,
		Resource:      resource,
		UserAgent:     device.UserAgent,
		IP:            device.IP,
		Scopes:        scopes,
	})
	if err != nil {
		return TokenResult{}, serverError("failed to persist refresh token")
	}

	return TokenResult{
		AccessToken:  access,
		TokenType:    TokenTypeBearer,
		ExpiresIn:    int64(ttl.Seconds()),
		RefreshToken: rawRefresh,
		Scope:        strings.Join(scopes, " "),
	}, nil
}

func deviceOf(devices []DeviceInfo) DeviceInfo {
	if len(devices) == 0 {
		return DeviceInfo{}
	}

	return devices[0]
}

func (s *Service) resolveClient(ctx context.Context, clientID string) (Client, error) {
	client, err := s.store.GetClient(ctx, clientID)
	if err == nil {
		return client, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return Client{}, serverError("client lookup failed")
	}
	if s.cimd != nil && IsCIMDClientID(clientID) {
		client, err := s.cimd.Fetch(ctx, clientID)
		if err != nil {
			return Client{}, fmt.Errorf("oauth: resolve CIMD client: %w", err)
		}

		return client, nil
	}

	return Client{}, invalidClientErr("unknown client_id")
}

func (s *Service) authenticateClient(ctx context.Context, clientID, clientSecret string) (Client, error) {
	if clientID == "" {
		return Client{}, invalidClientErr("client_id is required")
	}
	client, err := s.resolveClient(ctx, clientID)
	if err != nil {
		return Client{}, err
	}
	if client.IsPublic() {
		if clientSecret != "" {
			return Client{}, invalidClientErr("public client must not send client_secret")
		}

		return client, nil
	}
	if !VerifySecretHash(clientSecret, client.SecretHash) {
		return Client{}, invalidClientErr("invalid client credentials")
	}

	return client, nil
}

func (s *Service) resolveAuthorizeTarget(
	ctx context.Context, client Client, rawResource string,
) (Resource, Application, error) {
	resURI := normalizeResourceURI(rawResource)
	if resURI == "" && len(client.AllowedResources) == 1 {
		resURI = client.AllowedResources[0]
	}
	if resURI == "" {
		return Resource{}, Application{}, invalidTarget("resource parameter is required")
	}
	if !client.IsCIMD && len(client.AllowedResources) > 0 && !slices.Contains(client.AllowedResources, resURI) {
		return Resource{}, Application{}, invalidTarget("client is not permitted for requested resource")
	}

	res, err := s.store.GetResource(ctx, resURI)
	if err != nil {
		return Resource{}, Application{}, invalidTarget("unknown MCP resource")
	}
	if client.IsCIMD && !res.CIMDEnabled {
		return Resource{}, Application{}, invalidTarget("CIMD clients are disabled for this resource")
	}
	if !client.IsCIMD && client.ApplicationID != "" && res.ApplicationID != client.ApplicationID {
		return Resource{}, Application{}, invalidTarget("resource belongs to another application")
	}

	app, err := s.apps.GetPlatform(ctx, res.ApplicationID)
	if err != nil {
		return Resource{}, Application{}, serverError("application lookup failed")
	}

	return res, app, nil
}

func (s *Service) successRedirect(redirectURI, code, state string) string {
	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	if s.issuer != "" {
		q.Set("iss", s.issuer)
	}
	u.RawQuery = q.Encode()

	return u.String()
}

func (s *Service) errorRedirect(redirectURI, code, desc, state string) string {
	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	if s.issuer != "" {
		q.Set("iss", s.issuer)
	}
	u.RawQuery = q.Encode()

	return u.String()
}

func negotiateScopes(raw string, client Client, res Resource) ([]string, error) {
	allowed := res.AllowedScopes
	if len(client.AllowedScopes) > 0 {
		allowed = intersect(allowed, client.AllowedScopes)
	}

	requested := strings.Fields(raw)
	if len(requested) == 0 {
		return slices.Clone(allowed), nil
	}
	for _, sc := range requested {
		if !slices.Contains(allowed, sc) {
			return nil, invalidScope(fmt.Sprintf("scope %q is not allowed", sc))
		}
	}

	return requested, nil
}

func intersect(a, b []string) []string {
	if len(a) == 0 {
		return slices.Clone(b)
	}
	out := make([]string, 0, len(a))
	for _, item := range a {
		if slices.Contains(b, item) {
			out = append(out, item)
		}
	}

	return out
}

func coversScopes(granted, requested []string) bool {
	for _, sc := range requested {
		if !slices.Contains(granted, sc) {
			return false
		}
	}

	return true
}

func normalizeResourceURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return trimmed
	}
	if u.Path == "/" {
		u.Path = ""
	}

	return u.String()
}
