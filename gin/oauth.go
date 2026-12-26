package gin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// PathOAuthBegin starts a sign-in through the provider named by :provider.
	PathOAuthBegin = "/oauth/:provider"
	// PathOAuthCallback is where the provider sends the browser back.
	PathOAuthCallback = "/oauth/:provider/callback"
	// PathOAuthLink begins linking a provider for the signed-in user.
	PathOAuthLink = "/oauth/:provider/link"

	// OAuthBindingCookieName is the cookie that ties a callback to the browser
	// that began the flow.
	OAuthBindingCookieName = "oauth_binding"
	// OAuthBindingCookieHostName is the same cookie under the __Host- prefix,
	// which browsers only accept when it is Secure, has no Domain and Path=/. It
	// is the name unless Cookies.Insecure.
	OAuthBindingCookieHostName = HostPrefix + OAuthBindingCookieName

	// DefaultOAuthBindingTTL is how long the binding cookie lives, in seconds:
	// the time a user takes to approve at the provider.
	DefaultOAuthBindingTTL = 600

	// OAuthErrDenied is the code of a user who refused at the provider. The
	// OAuthErr constants are appended as ?error= to ErrorURL; they are stable and
	// the front end maps them to messages.
	OAuthErrDenied = "access_denied"
	// OAuthErrState is the code of a callback whose state or binding does not
	// match the ceremony.
	OAuthErrState = "invalid_state"
	// OAuthErrProvider is the code of an unknown or misconfigured provider.
	OAuthErrProvider = "unknown_provider"
	// OAuthErrExchange is the code of a failed code exchange or ID token check.
	OAuthErrExchange = "exchange_failed"
	// OAuthErrNotLinked is the code of a provider identity with no linked account.
	OAuthErrNotLinked = "account_not_linked"
	// OAuthErrSignUpDisabled is the code of an unknown email when sign-up is off.
	OAuthErrSignUpDisabled = "signup_disabled"
	// OAuthErrReturnTo is the code of a return URL outside the trusted origins.
	OAuthErrReturnTo = "return_to_not_trusted"
	// OAuthErrInactive is the code of an account that cannot sign in.
	OAuthErrInactive = "account_inactive"
	// OAuthErrAlreadyLinked is the code of a provider identity already linked to
	// another account.
	OAuthErrAlreadyLinked = "already_linked"
	// OAuthErrRateLimited is the code of a spent per-provider limit.
	OAuthErrRateLimited = "rate_limited"
	// OAuthErrUnavailable is the code of a provider that could not be reached.
	OAuthErrUnavailable = "temporarily_unavailable"
	// OAuthErrServer is the code of an unexpected failure.
	OAuthErrServer = "server_error"
)

// OAuthSignIn is the slice of identity's *Service the OAuth sign-in routes
// need. *identity.Service satisfies it.
type OAuthSignIn interface {
	BeginOAuth(ctx context.Context, provider, returnTo string) (identity.OAuthBegin, error)
	FinishOAuth(
		ctx context.Context,
		provider, code, state, binding string,
		device identityauth.DeviceInfo,
	) (identity.OAuthOutcome, error)
}

// OAuthLinker is the slice of identity's *Service the link route needs.
// *identity.Service satisfies it.
type OAuthLinker interface {
	BeginOAuthLink(
		ctx context.Context,
		claims identityauth.Claims,
		provider, returnTo string,
	) (identity.OAuthBegin, error)
}

// oauthLinkBody is what the link route answers: where to send the browser.
type oauthLinkBody struct {
	URL string `json:"url"`
}

// OAuthRoutes mounts the browser side of OAuth sign-in and linking. The
// browser is sent to the provider and comes back to a callback it navigates
// to, so every outcome of the sign-in routes is a redirect, never JSON:
//
//	GET /oauth/:provider?return_to=   302 to the provider, binding cookie set
//	GET /oauth/:provider/callback     302 to the outcome (below)
//	POST /oauth/:provider/link        200 {"url"}, binding cookie set
//
// The callback redirects to the flow's return_to (or SuccessURL) after a
// sign-in or a link, with the session cookies set for a sign-in; to TwoFAURL
// for a user with TOTP, carrying the pre-auth token in the URL fragment
// (#pre_auth_token=...), which a browser never sends to a server, and the
// destination as ?return_to=; and to ErrorURL with ?error=<code> (the
// OAuthErr... constants) for every failure. The state and the binding cookie
// are checked by identity; the binding cookie is __Host-, HttpOnly,
// SameSite=Lax and short-lived, and is cleared by the callback.
//
// RegisterSignIn goes on the public group. RegisterLink goes behind
// RequireAuth, RequireSession and RequireSameOrigin: it is a POST, so a
// cross-site page cannot start a link, and it needs a fresh session. The
// link route answers JSON like the account routes, through AbortError with
// Options.
type OAuthRoutes struct {
	SignIn OAuthSignIn
	Linker OAuthLinker
	// SuccessURL, TwoFAURL and ErrorURL are where the callback sends the
	// browser. They are fixed by the application, never taken from a request.
	SuccessURL string
	TwoFAURL   string
	ErrorURL   string
	// Options are passed to AbortError for the link route and read for logging.
	Options []Option
	// Cookies writes the session cookies of a finished sign-in; its Insecure
	// also decides the binding cookie's Secure and name.
	Cookies Cookies
	// BindingTTL is the binding cookie's lifetime in seconds; zero means
	// DefaultOAuthBindingTTL.
	BindingTTL int
}

// BindingCookieName is the binding cookie's name: __Host- unless Cookies.Insecure,
// plain otherwise (browsers refuse a __Host- cookie over HTTP).
func (r OAuthRoutes) BindingCookieName() string {
	if r.Cookies.Secured() {
		return OAuthBindingCookieHostName
	}

	return OAuthBindingCookieName
}

// RegisterSignIn mounts the begin and callback routes on g. It fails with
// ErrRoutesConfig for a missing service or redirect target, and with
// ErrCookiesConfig for cookies browsers would reject.
func (r OAuthRoutes) RegisterSignIn(g gin.IRoutes) error {
	if r.SignIn == nil {
		return fmt.Errorf("%w: no OAuth service", ErrRoutesConfig)
	}
	if r.SuccessURL == "" || r.TwoFAURL == "" || r.ErrorURL == "" {
		return fmt.Errorf("%w: SuccessURL, TwoFAURL and ErrorURL are required", ErrRoutesConfig)
	}
	if _, err := url.Parse(r.ErrorURL); err != nil {
		return fmt.Errorf("%w: ErrorURL: %w", ErrRoutesConfig, err)
	}
	if err := r.Cookies.Validate(); err != nil {
		return err
	}
	g.GET(PathOAuthBegin, r.begin)
	g.GET(PathOAuthCallback, r.callback)

	return nil
}

// RegisterLink mounts the link route on g, which must be behind RequireAuth.
// It fails with ErrRoutesConfig for a missing linker.
func (r OAuthRoutes) RegisterLink(g gin.IRoutes) error {
	if r.Linker == nil {
		return fmt.Errorf("%w: no OAuth linker", ErrRoutesConfig)
	}
	if err := r.Cookies.Validate(); err != nil {
		return err
	}
	g.POST(PathOAuthLink, r.link)

	return nil
}

func (r OAuthRoutes) begin(c *gin.Context) {
	started, err := r.SignIn.BeginOAuth(c.Request.Context(), c.Param("provider"), c.Query("return_to"))
	if err != nil {
		r.redirectError(c, err)

		return
	}
	r.setBinding(c, started.Binding)
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusFound, started.URL)
}

func (r OAuthRoutes) link(c *gin.Context) {
	cfg := newConfig(r.Options)
	claims, ok := Claims(c)
	if !ok {
		cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)

		return
	}
	var body struct {
		ReturnTo string `json:"return_to"`
	}
	if c.Request.ContentLength != 0 && !decodeBody(c, &cfg, &body) {
		return
	}
	started, err := r.Linker.BeginOAuthLink(c.Request.Context(), claims, c.Param("provider"), body.ReturnTo)
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	r.setBinding(c, started.Binding)
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, oauthLinkBody{URL: started.URL})
}

func (r OAuthRoutes) callback(c *gin.Context) {
	binding, _ := c.Cookie(r.BindingCookieName())
	r.clearBinding(c)
	c.Header("Cache-Control", "no-store")
	if c.Query("error") != "" {
		r.redirectCode(c, OAuthErrDenied)

		return
	}
	out, err := r.SignIn.FinishOAuth(
		c.Request.Context(), c.Param("provider"), c.Query("code"), c.Query("state"), binding, DeviceInfo(c),
	)
	if err != nil {
		r.redirectError(c, err)

		return
	}
	dest := r.SuccessURL
	if out.ReturnTo != "" {
		dest = out.ReturnTo
	}
	switch {
	case out.Link:
	case out.Result.NeedsTwoFA:
		r.redirectTwoFA(c, out.Result.PreAuthToken, out.ReturnTo)

		return
	case out.Result.Pair == nil:
		r.redirectCode(c, OAuthErrServer)

		return
	default:
		if err := r.Cookies.CheckAccessToken(out.Result.Pair.Access); err != nil {
			r.redirectError(c, err)

			return
		}
		r.Cookies.Set(c, *out.Result.Pair)
	}
	c.Redirect(http.StatusFound, dest)
}

// redirectTwoFA sends a user who owes a second factor to TwoFAURL. The token
// goes in the fragment, the destination in the query.
func (r OAuthRoutes) redirectTwoFA(c *gin.Context, preAuth, returnTo string) {
	u, err := url.Parse(r.TwoFAURL)
	if err != nil {
		r.redirectCode(c, OAuthErrServer)

		return
	}
	if returnTo != "" {
		q := u.Query()
		q.Set("return_to", returnTo)
		u.RawQuery = q.Encode()
	}
	u.Fragment = url.Values{"pre_auth_token": {preAuth}}.Encode()
	c.Redirect(http.StatusFound, u.String())
}

// redirectError logs what the front end cannot see and sends the browser to
// ErrorURL with the code for err.
func (r OAuthRoutes) redirectError(c *gin.Context, err error) {
	code := oauthErrorCode(err)
	if code == OAuthErrServer {
		cfg := newConfig(r.Options)
		cfg.logger.ErrorContext(c.Request.Context(), "identitygin: oauth error",
			"path", c.Request.URL.Path, "error", err)
	}
	r.redirectCode(c, code)
}

func (r OAuthRoutes) redirectCode(c *gin.Context, code string) {
	u, err := url.Parse(r.ErrorURL)
	if err != nil {
		c.Status(http.StatusInternalServerError)

		return
	}
	q := u.Query()
	q.Set("error", code)
	u.RawQuery = q.Encode()
	c.Redirect(http.StatusFound, u.String())
}

// oauthErrorCode maps an error of the OAuth flow to its stable code; anything
// unrecognized is OAuthErrServer and carries no detail.
func oauthErrorCode(err error) string {
	for _, rule := range []struct {
		target error
		code   string
	}{
		{identityauth.ErrUnavailable, OAuthErrUnavailable},
		{identity.ErrRateLimited, OAuthErrRateLimited},
		{identityauth.ErrOAuthStateInvalid, OAuthErrState},
		{identityauth.ErrOAuthProviderUnknown, OAuthErrProvider},
		{identityauth.ErrOAuthExchangeFailed, OAuthErrExchange},
		{identityauth.ErrOAuthAccountNotLinked, OAuthErrNotLinked},
		{identityauth.ErrOAuthSignUpDisabled, OAuthErrSignUpDisabled},
		{identityauth.ErrOAuthReturnToNotTrusted, OAuthErrReturnTo},
		{identityauth.ErrUserInactive, OAuthErrInactive},
		{identityauth.ErrAccountAlreadyLinked, OAuthErrAlreadyLinked},
	} {
		if errors.Is(err, rule.target) {
			return rule.code
		}
	}

	return OAuthErrServer
}

func (r OAuthRoutes) bindingTTL() int {
	if r.BindingTTL > 0 {
		return r.BindingTTL
	}

	return DefaultOAuthBindingTTL
}

// setBinding writes the binding cookie: HttpOnly, SameSite=Lax (it must come
// back on the provider's top-level redirect), Path=/ and no Domain, as the
// __Host- prefix requires.
func (r OAuthRoutes) setBinding(c *gin.Context, value string) {
	//nolint:gosec // Secure defaults true via r.Cookies.Secured(); opt-out only for local HTTP dev
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     r.BindingCookieName(),
		Value:    value,
		Path:     "/",
		MaxAge:   r.bindingTTL(),
		HttpOnly: true,
		Secure:   r.Cookies.Secured(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (r OAuthRoutes) clearBinding(c *gin.Context) {
	//nolint:gosec // Secure defaults true via r.Cookies.Secured(); opt-out only for local HTTP dev
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     r.BindingCookieName(),
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.Cookies.Secured(),
		SameSite: http.SameSiteLaxMode,
	})
}
