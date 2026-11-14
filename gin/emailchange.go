package gin

import (
	"context"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// PathEmailChange requests a change of the signed-in user's email address.
	PathEmailChange = "/email-change"
	// PathEmailChangeConfirm finishes it with the token mailed to the new one.
	PathEmailChangeConfirm = "/email-change/confirm"
)

// EmailChanger is the slice of identity's *Service the email-change routes
// need. *identity.Service satisfies it.
type EmailChanger interface {
	RequestEmailChangeFresh(ctx context.Context, claims identityauth.Claims, newEmail string) error
	ConfirmEmailChange(ctx context.Context, rawToken string) error
}

// EmailChangeRoutes mounts the email-change flow:
//
//	POST /email-change           {"new_email"}  202   (RegisterRequest, signed in)
//	POST /email-change/confirm   {"token"}      204   (RegisterConfirm, public)
//
// The request needs a fresh session: a stale one is a 401
// (auth.ErrStaleSession) and the front end asks the user to sign in again, and an
// impersonation token is a 403. It mails a notice to the current address and the
// confirmation token to the new one. The confirmation is what changes the
// address, so it is a public route (the link may be opened on another device); it
// ends every session of the account, so it clears this browser's cookies too.
//
// Mount RegisterRequest behind RequireAuth, RequireSession and RequireSameOrigin,
// and RegisterConfirm on a group with RequireSameOrigin. Errors go through
// AbortError with Options.
type EmailChangeRoutes struct {
	Service EmailChanger
	// Options are passed to AbortError for every error response.
	Options []Option
	// Cookies is cleared after a confirmation, which revokes the sessions.
	Cookies Cookies
}

// RegisterRequest mounts the request route on g, which must be behind
// RequireAuth. It fails with ErrRoutesConfig when there is no service.
func (r EmailChangeRoutes) RegisterRequest(g gin.IRoutes) error {
	if r.Service == nil {
		return fmt.Errorf("%w: no email-change service", ErrRoutesConfig)
	}
	g.POST(PathEmailChange, r.request)

	return nil
}

// RegisterConfirm mounts the confirmation route on g. It fails with
// ErrRoutesConfig when there is no service, and with ErrCookiesConfig for cookies
// browsers would reject.
func (r EmailChangeRoutes) RegisterConfirm(g gin.IRoutes) error {
	if r.Service == nil {
		return fmt.Errorf("%w: no email-change service", ErrRoutesConfig)
	}
	if err := r.Cookies.Validate(); err != nil {
		return err
	}
	g.POST(PathEmailChangeConfirm, r.confirm)

	return nil
}

func (r EmailChangeRoutes) request(c *gin.Context) {
	cfg := newConfig(r.Options)
	claims, ok := Claims(c)
	if !ok {
		cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)

		return
	}
	var body struct {
		NewEmail string `json:"new_email"`
	}
	if !decodeBody(c, &cfg, &body) {
		return
	}
	if body.NewEmail == "" {
		cfg.respond(c, http.StatusBadRequest, msgBadRequest)

		return
	}
	if err := r.Service.RequestEmailChangeFresh(c.Request.Context(), claims, body.NewEmail); err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	c.Status(http.StatusAccepted)
}

func (r EmailChangeRoutes) confirm(c *gin.Context) {
	cfg := newConfig(r.Options)
	var body struct {
		Token string `json:"token"`
	}
	if !decodeBody(c, &cfg, &body) {
		return
	}
	if body.Token == "" {
		cfg.respond(c, http.StatusBadRequest, msgBadRequest)

		return
	}
	if err := r.Service.ConfirmEmailChange(c.Request.Context(), body.Token); err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	// Every session of the account ended with the change; so does this browser's.
	r.Cookies.Clear(c)
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusNoContent)
}
