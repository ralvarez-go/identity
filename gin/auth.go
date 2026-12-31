// Package gin is the gin adapter for identity: the HTTP glue every app
// built on go.ralva.dev/identity would otherwise copy — a RequireAuth
// middleware that accepts either a personal access token or the session
// cookie, and the token cookie helpers. It lives outside identity so identity
// itself stays free of any HTTP framework.
package gin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/pat"

	ginlib "go.ralva.dev/lib/http/gin"
	"go.ralva.dev/lib/http/rest/problem"
)

const (
	// bearerScheme is the "Authorization: Bearer <token>" auth-scheme.
	bearerScheme = "Bearer"
	// jwtDots is the number of dots in a compact JWT.
	jwtDots = 2

	claimsCtxKey ctxKey = iota
	methodCtxKey
	bearerCtxKey

	msgUnauthorized        = "unauthorized"
	msgForbidden           = "forbidden"
	msgSessionRequired     = "session credential required"
	msgInternal            = "internal server error"
	msgIdentityUnavailable = "identity service temporarily unavailable"
)

// errNoCredential marks a request that carried no usable credential.
var errNoCredential = errors.New("identitygin: no credential")

type statusMessageResponse struct {
	Message string `json:"message"`
	Status  int    `json:"status"`
}

// ctxKey is the type of the unexported context keys RequireAuth stores its
// results under; no other package can construct one.
type ctxKey uint8

// Authenticator is the slice of *identity.Service that RequireAuth needs: it
// resolves a cookie access token or a personal access token to claims.
// *identity.Service satisfies it.
type Authenticator interface {
	ValidateAccessToken(ctx context.Context, raw string) (identityauth.Claims, error)
	AuthenticatePAT(ctx context.Context, raw string) (identityauth.Claims, error)
}

// PermissionResolver is the slice of *identity.Service that RequirePermission
// needs: it resolves a user's permission codes (cached inside identity).
// *identity.Service satisfies it.
type PermissionResolver interface {
	GetUserPermissions(ctx context.Context, userID string) ([]string, error)
}

// PermissionConfig replaces RequirePermissionWith's default responses so an app
// can answer in its own error envelope. Each handler must write the response;
// the middleware aborts the request after calling it. A nil field keeps the
// default JSON response.
type PermissionConfig struct {
	// Unauthorized answers a request that reached the middleware without
	// claims, i.e. one not running behind RequireAuth.
	Unauthorized func(*gin.Context)
	// Forbidden answers a caller that lacks a required permission.
	Forbidden func(*gin.Context)
	// InternalError answers a failure to resolve the caller's permissions.
	InternalError func(*gin.Context)
}

// Option customizes RequireAuth, RequireSession, RequireSameOrigin and
// AbortError.
type Option func(*config)

type config struct {
	unauthorized  func(*gin.Context)
	internalError func(*gin.Context)
	forbidden     func(*gin.Context)
	mapper        func(error) (problem.Problem, bool)
	logger        *slog.Logger
	accessCookie  string
	retryAfter    time.Duration
	problem       bool
	bearerSession bool
}

func newConfig(opts []Option) config {
	cfg := config{accessCookie: AccessCookieName}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.logger == nil {
		cfg.logger = slog.Default()
	}

	return cfg
}

// respond writes the default error response for status: an RFC 9457 problem
// under WithProblem, the {status, message} body otherwise. It aborts.
func (cfg *config) respond(c *gin.Context, status int, message string) {
	cfg.respondProblem(c, problem.FromStatus(status, message))
}

// respondProblem is respond for an already built problem.
func (cfg *config) respondProblem(c *gin.Context, p problem.Problem) {
	if p.Status == 0 {
		p.Status = http.StatusInternalServerError
	}
	if cfg.problem {
		ginlib.AbortProblem(c, p)

		return
	}
	c.AbortWithStatusJSON(p.Status, statusMessageResponse{Status: p.Status, Message: p.Detail})
}

// deny answers with fn when set, the default response for status otherwise,
// and always aborts.
func (cfg *config) deny(c *gin.Context, fn func(*gin.Context), status int, message string) {
	if fn == nil {
		cfg.respond(c, status, message)

		return
	}
	fn(c)
	c.Abort()
}

// WithUnauthorized replaces the default 401 response, so an app can answer in
// its own error envelope. The handler must write the response; RequireAuth
// aborts the request after calling it.
func WithUnauthorized(fn func(*gin.Context)) Option {
	return func(cfg *config) { cfg.unauthorized = fn }
}

// WithInternalError replaces the default 500 response RequireAuth gives when
// authentication fails for a reason other than a rejected credential (a
// database or cache outage). The handler must write the response; RequireAuth
// aborts the request after calling it.
func WithInternalError(fn func(*gin.Context)) Option {
	return func(cfg *config) { cfg.internalError = fn }
}

// WithForbidden replaces the default 403 response of RequireSession and
// RequireSameOrigin and of AbortError. The handler must write the response;
// the middleware aborts the request after calling it.
func WithForbidden(fn func(*gin.Context)) Option {
	return func(cfg *config) { cfg.forbidden = fn }
}

// WithProblem makes the default error responses RFC 9457 problem details
// (application/problem+json, through ginlib.AbortProblem) instead of the
// {"status","message"} body. Responses replaced through WithUnauthorized,
// WithInternalError or WithForbidden are unaffected.
func WithProblem() Option {
	return func(cfg *config) { cfg.problem = true }
}

// WithLogger sets the logger that records authentication infrastructure
// failures and unmapped AbortError errors. The default is slog.Default().
func WithLogger(l *slog.Logger) Option {
	return func(cfg *config) { cfg.logger = l }
}

// WithAccessCookieName makes RequireAuth read the access token from a cookie
// named name instead of AccessCookieName. Use it with Cookies.AccessName when
// Cookies.HostPrefix is set.
func WithAccessCookieName(name string) Option {
	return func(cfg *config) {
		if name != "" {
			cfg.accessCookie = name
		}
	}
}

// WithBearerSession makes RequireAuth also accept a session access token (the
// JWT the access cookie carries) presented as "Authorization: Bearer <jwt>".
// A token shaped like a JWT is validated as a session token first and only
// falls back to a PAT lookup when it is not a valid JWT; a session token that
// is expired or revoked is rejected without a PAT lookup. Such a request is
// MethodSession. Off by default: a JWT in a Bearer header is then a PAT
// lookup, which rejects it.
func WithBearerSession() Option {
	return func(cfg *config) { cfg.bearerSession = true }
}

// WithRetryAfter sets the Retry-After header AbortError adds to a 429 for
// auth.ErrLockedOut. identity does not report the remaining lockout, so the
// app passes its throttle window. A rate-limited flow
// (identity.RateLimitedError) carries its own delay, which wins over this
// value. Zero (the default) sends no header unless the error carries one.
func WithRetryAfter(d time.Duration) Option {
	return func(cfg *config) { cfg.retryAfter = d }
}

// WithErrorMapper lets AbortError translate app-specific errors first (a
// password policy failure, say). When fn returns ok the problem is used as is;
// its Status must be set.
func WithErrorMapper(fn func(error) (problem.Problem, bool)) Option {
	return func(cfg *config) { cfg.mapper = fn }
}

// RequireAuth returns a middleware that rejects requests lacking a valid,
// non-revoked credential: either an "Authorization: Bearer <PAT>" header or the
// access token cookie. On success the resolved claims are stored under
// typed context key read by Claims and the credential source read by AuthMethod;
// a PAT resolves to the same claims a cookie session does,
// so downstream authorization runs unchanged whichever credential was used.
//
// Only the first Authorization header is considered.
//
// A Bearer header is authoritative: if present it is the only credential
// considered, and a bad one is a 401 even when a valid cookie is also sent, so
// a client cannot mask a rejected token behind a session. The Bearer scheme is
// matched case-insensitively (RFC 9110).
//
// Only a rejected credential is a 401. A failure wrapping auth.ErrUnavailable
// (the database or cache behind identity is down) is a 503 and answers before
// WithInternalError runs. Any other failure is logged and answered with a 500,
// see WithInternalError, so an outage never looks like a logged-out user.
func RequireAuth(a Authenticator, opts ...Option) gin.HandlerFunc {
	cfg := newConfig(opts)

	return func(c *gin.Context) {
		claims, method, viaBearer, err := authenticate(c, a, &cfg)
		switch {
		case err == nil:
			c.Set(claimsCtxKey, claims)
			c.Set(methodCtxKey, method)
			c.Set(bearerCtxKey, viaBearer)
			c.Next()
		case isRejection(err):
			cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)
		case errors.Is(err, identityauth.ErrUnavailable):
			cfg.logger.ErrorContext(c.Request.Context(), "identitygin: authentication backend unavailable",
				slog.String("path", c.Request.URL.Path), slog.Any("error", err))
			cfg.respond(c, http.StatusServiceUnavailable, msgIdentityUnavailable)
		default:
			cfg.logger.ErrorContext(c.Request.Context(), "identitygin: authentication failed",
				slog.String("path", c.Request.URL.Path), slog.Any("error", err))
			cfg.deny(c, cfg.internalError, http.StatusInternalServerError, msgInternal)
		}
	}
}

// isRejection reports whether err means the credential is bad, as opposed to
// the authentication backend having failed.
func isRejection(err error) bool {
	for _, target := range []error{
		errNoCredential,
		identityauth.ErrTokenInvalid,
		identityauth.ErrTokenExpired,
		identityauth.ErrTokenRevoked,
		identityauth.ErrUserInactive,
		identityauth.ErrNotMember,
		pat.ErrNotFound,
		pat.ErrRevoked,
		pat.ErrExpired,
		identity.ErrPATsNotConfigured,
	} {
		if errors.Is(err, target) {
			return true
		}
	}

	return false
}

// bearerToken extracts the token of an "Authorization: Bearer <token>" header.
// The scheme is case-insensitive (RFC 9110 section 11.1) and any whitespace
// (space, tab, runs of either) separates it from the token. Only the first
// Authorization header is read. ok is false for any other scheme or no header;
// a Bearer header that is malformed (no token, or extra fields) is still ok
// with an empty token, so it stays authoritative and is rejected.
func bearerToken(c *gin.Context) (token string, ok bool) {
	fields := strings.Fields(c.GetHeader("Authorization"))
	if len(fields) == 0 || !strings.EqualFold(fields[0], bearerScheme) {
		return "", false
	}
	if len(fields) != 2 {
		return "", true
	}

	return fields[1], true
}

// authenticate resolves the request's credential. viaBearer reports whether it
// came from the Authorization header rather than the cookie.
func authenticate(
	c *gin.Context,
	a Authenticator,
	cfg *config,
) (claims identityauth.Claims, method Method, viaBearer bool, err error) {
	ctx := c.Request.Context()

	if token, ok := bearerToken(c); ok {
		claims, method, err = authenticateBearer(ctx, a, cfg, token)

		return claims, method, true, err
	}

	cookie := joinedCookie(c, cfg.accessCookie)
	if cookie == "" {
		return identityauth.Claims{}, MethodNone, false, errNoCredential
	}
	claims, err = a.ValidateAccessToken(ctx, cookie)
	if err != nil {
		return identityauth.Claims{}, MethodNone, false,
			fmt.Errorf("identitygin: validate access token: %w", err)
	}

	return claims, MethodSession, false, nil
}

// authenticateBearer resolves a Bearer token: under WithBearerSession a
// JWT-shaped one is tried as a session token first, everything else is a PAT.
func authenticateBearer(
	ctx context.Context,
	a Authenticator,
	cfg *config,
	token string,
) (identityauth.Claims, Method, error) {
	if cfg.bearerSession && strings.Count(token, ".") == jwtDots {
		claims, err := a.ValidateAccessToken(ctx, token)
		if err == nil {
			return claims, MethodSession, nil
		}
		if !errors.Is(err, identityauth.ErrTokenInvalid) {
			return identityauth.Claims{}, MethodNone, fmt.Errorf("identitygin: validate bearer session token: %w", err)
		}
	}
	claims, err := a.AuthenticatePAT(ctx, token)
	if err != nil {
		return identityauth.Claims{}, MethodNone, fmt.Errorf("identitygin: authenticate pat: %w", err)
	}

	return claims, MethodPAT, nil
}

// Claims returns the claims RequireAuth stored for this request. ok is false
// when the route did not run behind RequireAuth.
func Claims(c *gin.Context) (identityauth.Claims, bool) {
	v, ok := c.Get(claimsCtxKey)
	if !ok {
		return identityauth.Claims{}, false
	}
	claims, isClaims := v.(identityauth.Claims)

	return claims, isClaims
}

// SetClaimsForTest stores claims as RequireAuth would, so a test of a handler or
// a middleware downstream can run without a real credential. It bypasses
// authentication: never call it from a handler with untrusted input, and never
// in production code. RequireAuth is the only production writer.
func SetClaimsForTest(c *gin.Context, claims identityauth.Claims) {
	c.Set(claimsCtxKey, claims)
}

// authenticatedByBearer reports whether RequireAuth accepted this request's
// credential from the Authorization header (a PAT, or a session JWT under
// WithBearerSession).
func authenticatedByBearer(c *gin.Context) bool {
	v, _ := c.Get(bearerCtxKey)
	viaBearer, _ := v.(bool)

	return viaBearer && AuthMethod(c) != MethodNone
}

func defaultForbidden(c *gin.Context) {
	c.JSON(http.StatusForbidden, statusMessageResponse{Status: http.StatusForbidden, Message: msgForbidden})
}

func defaultInternalError(c *gin.Context) {
	c.JSON(
		http.StatusInternalServerError,
		statusMessageResponse{Status: http.StatusInternalServerError, Message: msgInternal},
	)
}

func defaultUnauthorized(c *gin.Context) {
	c.JSON(http.StatusUnauthorized, statusMessageResponse{Status: http.StatusUnauthorized, Message: msgUnauthorized})
}

// RequirePermission is RequirePermissionWith with the default responses.
func RequirePermission(a PermissionResolver, codes ...string) gin.HandlerFunc {
	return RequirePermissionWith(a, PermissionConfig{}, codes...)
}

// RequirePermissionWith returns a middleware that aborts with 403 unless the
// authenticated user holds every one of codes. It must run behind RequireAuth:
// without claims in the context it answers with the unauthorized response. A
// failure to resolve permissions is a 500, never a grant. With no codes it
// only asserts that the request is authenticated.
func RequirePermissionWith(a PermissionResolver, cfg PermissionConfig, codes ...string) gin.HandlerFunc {
	deny := func(c *gin.Context, fn, fallback func(*gin.Context)) {
		if fn == nil {
			fn = fallback
		}
		fn(c)
		c.Abort()
	}

	return func(c *gin.Context) {
		claims, ok := Claims(c)
		if !ok {
			deny(c, cfg.Unauthorized, defaultUnauthorized)

			return
		}
		if len(codes) > 0 {
			held, err := a.GetUserPermissions(c.Request.Context(), claims.UserID)
			if err != nil {
				deny(c, cfg.InternalError, defaultInternalError)

				return
			}
			if !holdsAll(held, codes) || !withinScopes(claims.Scopes, codes) {
				deny(c, cfg.Forbidden, defaultForbidden)

				return
			}
		}
		c.Next()
	}
}

// withinScopes reports whether the credential's scopes allow every code. An
// empty scope list is a session token (or a personal access token created
// without scopes) and narrows nothing; a scoped PAT allows only what it lists,
// whatever the user holds.
func withinScopes(scopes *identityauth.PermissionScopes, required []string) bool {
	if scopes == nil || len(scopes.Codes) == 0 {
		return true
	}

	return holdsAll(scopes.Codes, required)
}

// holdsAll reports whether held contains every one of required.
func holdsAll(held, required []string) bool {
	set := make(map[string]struct{}, len(held))
	for _, p := range held {
		set[p] = struct{}{}
	}
	for _, code := range required {
		if _, ok := set[code]; !ok {
			return false
		}
	}

	return true
}

// DeviceInfo captures the caller's user agent and client IP as the
// identityauth.DeviceInfo identity records on login, refresh, 2FA and WebAuthn
// ceremonies. The IP is gin's ClientIP, so it follows the engine's trusted
// proxy configuration.
func DeviceInfo(c *gin.Context) identityauth.DeviceInfo {
	return identityauth.DeviceInfo{
		UserAgent: c.Request.UserAgent(),
		IP:        c.ClientIP(),
	}
}
