package gin

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"
)

// PathImpersonate starts an impersonation (POST) and ends it (DELETE).
const PathImpersonate = "/impersonate"

// Impersonator is the slice of identity's *Service the impersonation routes
// need. *identity.Service satisfies it.
type Impersonator interface {
	Impersonate(
		ctx context.Context,
		actor identityauth.Claims,
		targetUserID, reason string,
	) (identity.Impersonation, error)
	EndImpersonation(ctx context.Context, claims identityauth.Claims) error
}

// impersonationBody is what a started impersonation answers. The token itself is
// in the access cookie, never in the body.
type impersonationBody struct {
	ExpiresAt time.Time `json:"expires_at"`
	UserID    string    `json:"user_id"`
}

// ImpersonationRoutes mounts an administrator acting as a user:
//
//	POST   /impersonate   {"user_id","reason"}  200 {"user_id","expires_at"}
//	DELETE /impersonate                          204
//
// Starting writes the impersonation token as the access cookie, replacing the
// administrator's own and leaving their refresh cookie, so the browser now acts as
// the user until the token expires. Ending revokes the token and clears the access
// cookie, and the administrator's next refresh brings their own session back. A
// refresh while impersonating does the same, which ends it. Under
// WithBearerSession a client that keeps tokens itself can read the token from the
// cookie like any other.
//
// Gate the start route with a permission (RequirePermission) in addition to
// RequireAuth, RequireSession and RequireSameOrigin: identity does not know which
// of your roles may impersonate. The end route needs RequireAuth and
// RequireSameOrigin only, since the caller holds the impersonation token. Both
// record the audit trail when mounted behind Audit: the start names the user as
// the target and carries the reason, and Audit attributes every request made
// under the token to the administrator. Errors go through AbortError with
// Options.
type ImpersonationRoutes struct {
	Service Impersonator
	// Options are passed to AbortError for every error response.
	Options []Option
	// Cookies writes and clears the access cookie.
	Cookies Cookies
}

// RegisterStart mounts the start route on g. It fails with ErrRoutesConfig when
// there is no service, and with ErrCookiesConfig for cookies browsers would
// reject.
func (r ImpersonationRoutes) RegisterStart(g gin.IRoutes) error {
	if err := r.validate(); err != nil {
		return err
	}
	g.POST(PathImpersonate, r.start)

	return nil
}

// RegisterEnd mounts the end route on g, with the same failures as RegisterStart.
func (r ImpersonationRoutes) RegisterEnd(g gin.IRoutes) error {
	if err := r.validate(); err != nil {
		return err
	}
	g.DELETE(PathImpersonate, r.end)

	return nil
}

func (r ImpersonationRoutes) validate() error {
	if r.Service == nil {
		return fmt.Errorf("%w: no impersonation service", ErrRoutesConfig)
	}

	return r.Cookies.Validate()
}

func (r ImpersonationRoutes) start(c *gin.Context) {
	cfg := newConfig(r.Options)
	claims, ok := Claims(c)
	if !ok {
		cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)

		return
	}
	var body struct {
		UserID string `json:"user_id"`
		Reason string `json:"reason"`
	}
	if !decodeBody(c, &cfg, &body) {
		return
	}
	if body.UserID == "" {
		cfg.respond(c, http.StatusBadRequest, msgBadRequest)

		return
	}
	SetAuditTarget(c, body.UserID)
	SetAuditDetail(c, "reason", body.Reason)

	imp, err := r.Service.Impersonate(c.Request.Context(), claims, body.UserID, body.Reason)
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	SetAuditDetail(c, "token_id", imp.TokenID)
	if err := r.Cookies.CheckAccessToken(imp.Access); err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	r.Cookies.SetAccess(c, imp.Access, secondsUntil(imp.ExpiresAt))
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, impersonationBody{UserID: body.UserID, ExpiresAt: imp.ExpiresAt})
}

func (r ImpersonationRoutes) end(c *gin.Context) {
	cfg := newConfig(r.Options)
	claims, ok := Claims(c)
	if !ok {
		cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)

		return
	}
	SetAuditTarget(c, claims.UserID)
	if err := r.Service.EndImpersonation(c.Request.Context(), claims); err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	r.Cookies.ClearAccess(c)
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusNoContent)
}

// secondsUntil is the whole seconds from now to t, at least one.
func secondsUntil(t time.Time) int {
	return max(1, int(math.Ceil(time.Until(t).Seconds())))
}
