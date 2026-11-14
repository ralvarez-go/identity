package gin

import (
	"context"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// PathMagicLink requests a sign-in link.
	PathMagicLink = "/magic-link"
	// PathMagicLinkVerify finishes it with the token.
	PathMagicLinkVerify = "/magic-link/verify"
	// PathEmailCode requests a sign-in code.
	PathEmailCode = "/email-code"
	// PathEmailCodeVerify finishes it with the code.
	PathEmailCodeVerify = "/email-code/verify"
)

// MagicLinkSignIn is the slice of identity's *Service the magic-link routes
// need. *identity.Service satisfies it.
type MagicLinkSignIn interface {
	RequestMagicLink(ctx context.Context, emailAddr string) error
	FinishMagicLink(ctx context.Context, token string, device identityauth.DeviceInfo) (identityauth.Result, error)
}

// EmailCodeSignIn is the slice of identity's *Service the email-code routes
// need. *identity.Service satisfies it.
type EmailCodeSignIn interface {
	RequestEmailCode(ctx context.Context, emailAddr string) error
	FinishEmailCode(
		ctx context.Context,
		emailAddr, code string,
		device identityauth.DeviceInfo,
	) (identityauth.Result, error)
}

// EmailSignInRoutes mounts the magic-link and email-code sign-in flows. A flow
// is mounted when its service is set (pass the same *identity.Service to
// either or both); it must be enabled on that service (identity.WithEmailSignIn).
//
// Four JSON routes, all POST, under the group they are registered on:
//
//	/magic-link         {"email"}          202, the same for every address
//	/magic-link/verify  {"token"}          sign in
//	/email-code         {"email"}          202, the same for every address
//	/email-code/verify  {"email","code"}   sign in
//
// The link is finished with a POST, not a GET: the page the mailed link opens
// reads the token from its URL and posts it, so a mail scanner that fetches
// the link cannot spend it. A finished sign-in answers as described on
// signInResponse: the session cookies and the user, or the pre-auth token of a
// user with TOTP, who must finish through the two-factor step. The request
// routes never reveal whether an address has an account.
//
// The routes are unauthenticated and set cookies, so mount RequireSameOrigin
// on the group, and keep the identity rate limits (identity.WithFlowLimit)
// configured: the code flow in particular depends on them. Errors go through
// AbortError with Options.
type EmailSignInRoutes struct {
	MagicLink MagicLinkSignIn
	EmailCode EmailCodeSignIn
	// Options are passed to AbortError for every error response.
	Options []Option
	// Cookies writes the session cookies of a finished sign-in.
	Cookies Cookies
}

// Register mounts the chosen flows on g. It fails with ErrRoutesConfig when
// no flow is set, and with ErrCookiesConfig for cookies
// browsers would reject.
func (r EmailSignInRoutes) Register(g gin.IRoutes) error {
	if r.MagicLink == nil && r.EmailCode == nil {
		return fmt.Errorf("%w: no flow chosen", ErrRoutesConfig)
	}
	if err := r.Cookies.Validate(); err != nil {
		return err
	}
	if r.MagicLink != nil {
		g.POST(PathMagicLink, r.requestHandler(r.MagicLink.RequestMagicLink))
		g.POST(PathMagicLinkVerify, r.magicLinkVerify)
	}
	if r.EmailCode != nil {
		g.POST(PathEmailCode, r.requestHandler(r.EmailCode.RequestEmailCode))
		g.POST(PathEmailCodeVerify, r.emailCodeVerify)
	}

	return nil
}

// requestHandler answers 202 for a request flow once send has run.
func (r EmailSignInRoutes) requestHandler(send func(context.Context, string) error) gin.HandlerFunc {
	cfg := newConfig(r.Options)

	return func(c *gin.Context) {
		var body struct {
			Email string `json:"email"`
		}
		if !decodeBody(c, &cfg, &body) {
			return
		}
		if body.Email == "" {
			cfg.respond(c, http.StatusBadRequest, msgBadRequest)

			return
		}
		if err := send(c.Request.Context(), body.Email); err != nil {
			AbortError(c, err, r.Options...)

			return
		}
		c.Status(http.StatusAccepted)
	}
}

func (r EmailSignInRoutes) magicLinkVerify(c *gin.Context) {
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
	res, err := r.MagicLink.FinishMagicLink(c.Request.Context(), body.Token, DeviceInfo(c))
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	respondSignIn(c, r.Cookies, res, r.Options)
}

func (r EmailSignInRoutes) emailCodeVerify(c *gin.Context) {
	cfg := newConfig(r.Options)
	var body struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if !decodeBody(c, &cfg, &body) {
		return
	}
	if body.Email == "" || body.Code == "" {
		cfg.respond(c, http.StatusBadRequest, msgBadRequest)

		return
	}
	res, err := r.EmailCode.FinishEmailCode(c.Request.Context(), body.Email, body.Code, DeviceInfo(c))
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	respondSignIn(c, r.Cookies, res, r.Options)
}
