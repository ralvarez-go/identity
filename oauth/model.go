// Package oauth implements MCP-focused OAuth 2.1 authorization (PKCE S256,
// RFC 8414 metadata, RFC 8707 resource binding, RFC 9207 issuer identification,
// pre-registered clients, and Client ID Metadata Documents).
package oauth

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	statusBadRequest   = 400
	statusUnauthorized = 401
	statusServerError  = 500
)

// Grant and challenge constants.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
	CodeChallengeS256      = "S256"
	ResponseTypeCode       = "code"
	AuthMethodNone         = "none"
	AuthMethodBasic        = "client_secret_basic"
	AuthMethodPost         = "client_secret_post"
)

// Scope names a deployment may register for an MCP or first-party API resource.
const (
	ScopeMCP           = "mcp"
	ScopeMCPRead       = "mcp:read"
	ScopeMCPWrite      = "mcp:write"
	ScopeAPI           = "api"
	ScopeOfflineAccess = "offline_access"
)

// OAuth error codes returned by the protocol surface.
const (
	ErrorCodeInvalidRequest       = "invalid_request"
	ErrorCodeInvalidClient        = "invalid_client"
	ErrorCodeInvalidGrant         = "invalid_grant"
	ErrorCodeInvalidTarget        = "invalid_target"
	ErrorCodeInvalidScope         = "invalid_scope"
	ErrorCodeServerError          = "server_error"
	ErrorCodeAccessDenied         = "access_denied"
	ErrorCodeUnsupportedGrantType = "unsupported_grant_type"
)

// TokenTypeBearer is the token type every access token this package issues has.
const TokenTypeBearer = "Bearer"

// Endpoint paths Metadata advertises.
const (
	PathAuthorize                   = "/oauth/authorize"
	PathToken                       = "/oauth/token" //nolint:gosec // OAuth2 endpoint path, not a credential
	PathRevoke                      = "/oauth/revoke"
	PathJWKS                        = "/.well-known/jwks.json"
	PathAuthorizationServerMetadata = "/.well-known/oauth-authorization-server"
	PathOpenIDConfiguration         = "/.well-known/openid-configuration"
)

// Resource maps a canonical RFC 8707 MCP resource URI (for example
// "https://app-two.example.test/mcp") to an application and allowed scopes.
type Resource struct {
	CreatedAt     time.Time
	URI           string
	ApplicationID string
	AllowedScopes []string
	CIMDEnabled   bool
}

// Application is the application a resource or client belongs to.
type Application struct {
	ID                string
	Code              string
	Name              string
	PoolID            string
	RequireMembership bool
}

// Client is a pre-registered or CIMD-resolved OAuth 2.1 client.
type Client struct {
	CreatedAt        time.Time
	ID               string
	ApplicationID    string
	Name             string
	SecretHash       string
	RedirectURIs     []string
	AllowedResources []string
	AllowedScopes    []string
	IsCIMD           bool
}

// AuthCode is a single-use authorization code bound to client, redirect URI,
// resource, scopes, PKCE challenge, and authenticated user.
type AuthCode struct {
	ExpiresAt           time.Time
	AuthTime            time.Time
	UsedAt              *time.Time
	CodeHash            string
	ClientID            string
	ApplicationID       string
	UserID              string
	RedirectURI         string
	Resource            string
	CodeChallenge       string
	CodeChallengeMethod string
	Scopes              []string
}

// RefreshToken is a rotating opaque refresh token bound to a family for reuse
// detection.
type RefreshToken struct {
	CreatedAt     time.Time
	LastUsedAt    time.Time
	ExpiresAt     time.Time
	AuthTime      time.Time
	RevokedAt     *time.Time
	TokenHash     string
	FamilyID      string
	ClientID      string
	ApplicationID string
	UserID        string
	Resource      string
	UserAgent     string
	IP            string
	Scopes        []string
}

// Grant is one live OAuth grant: a rotating refresh-token family with the
// client and application that hold it, as the user sees it in their sessions.
type Grant struct {
	CreatedAt       time.Time
	LastUsedAt      time.Time
	ExpiresAt       time.Time
	AuthTime        time.Time
	FamilyID        string
	UserID          string
	ClientID        string
	ClientName      string
	ApplicationID   string
	ApplicationCode string
	ApplicationName string
	Resource        string
	UserAgent       string
	IP              string
	Scopes          []string
}

// DeviceInfo describes the client that exchanged an authorization code or
// rotated a refresh token; stored on the token for the sessions list.
type DeviceInfo struct {
	UserAgent string
	IP        string
}

// ConsentView is one remembered OAuth consent with its client and application
// display names resolved where available.
type ConsentView struct {
	GrantedAt       time.Time
	ClientID        string
	ClientName      string
	ApplicationID   string
	ApplicationCode string
	ApplicationName string
	Scopes          []string
}

// Consent records that a user approved a client for an application and scope set.
type Consent struct {
	GrantedAt     time.Time
	UserID        string
	ClientID      string
	ApplicationID string
	Scopes        []string
}

// Metadata is the RFC 8414 Authorization Server Metadata payload.
type Metadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	RevocationEndpoint                         string   `json:"revocation_endpoint,omitempty"`
	JWKSURI                                    string   `json:"jwks_uri"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported                            []string `json:"scopes_supported,omitempty"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
}

// AuthorizeRequest carries the query parameters of GET /oauth/authorize.
type AuthorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
}

// ResolvedAuthorize is a validated authorization request ready for login and
// consent.
type ResolvedAuthorize struct {
	ApplicationID   string
	ApplicationCode string
	ApplicationName string
	PoolID          string
	RedirectURI     string
	Resource        string
	State           string
	CodeChallenge   string
	Scopes          []string
	Client          Client
	RequireMember   bool
}

// LoginOutcome describes the next step after submitting user credentials.
type LoginOutcome struct {
	AuthTime     time.Time
	UserID       string
	PreAuthToken string
	RedirectURL  string
	NeedsTwoFA   bool
	NeedsConsent bool
}

// TokenResult is returned by ExchangeCode and ExchangeRefresh.
type TokenResult struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	ExpiresIn    int64  `json:"expires_in"`
}

// Error is an RFC 6749 / RFC 8707 OAuth error returned by the protocol surface.
type Error struct {
	Code        string
	Description string
	Status      int
}

// Error implements error.
func (e *Error) Error() string {
	if e.Description == "" {
		return e.Code
	}

	return fmt.Sprintf("%s: %s", e.Code, e.Description)
}

// IsPublic reports whether the client authenticates with PKCE only (no secret).
func (c Client) IsPublic() bool {
	return c.SecretHash == ""
}

// IsCIMDClientID reports whether clientID looks like an HTTPS Client ID
// Metadata Document URL.
func IsCIMDClientID(clientID string) bool {
	u, err := url.Parse(clientID)
	if err != nil {
		return false
	}

	return strings.EqualFold(u.Scheme, "https") && u.Host != "" && u.User == nil &&
		u.Fragment == "" && u.Path != "" && u.Path != "/"
}

func newOAuthError(status int, code, desc string) *Error {
	return &Error{Status: status, Code: code, Description: desc}
}

// InvalidClientError returns an RFC 6749 invalid_client error. Adapters that
// resolve a client outside this package return it so the service can surface
// the standard error unchanged.
func InvalidClientError(desc string) *Error {
	return invalidClientErr(desc)
}

func invalidRequest(desc string) *Error {
	return newOAuthError(statusBadRequest, ErrorCodeInvalidRequest, desc)
}

func invalidClientErr(desc string) *Error {
	return newOAuthError(statusUnauthorized, ErrorCodeInvalidClient, desc)
}

func invalidGrant(desc string) *Error {
	return newOAuthError(statusBadRequest, ErrorCodeInvalidGrant, desc)
}

func invalidTarget(desc string) *Error {
	return newOAuthError(statusBadRequest, ErrorCodeInvalidTarget, desc)
}

func invalidScope(desc string) *Error {
	return newOAuthError(statusBadRequest, ErrorCodeInvalidScope, desc)
}

func serverError(desc string) *Error {
	return newOAuthError(statusServerError, ErrorCodeServerError, desc)
}
