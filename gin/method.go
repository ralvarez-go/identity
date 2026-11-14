package gin

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	// MethodNone means the request did not run behind RequireAuth.
	MethodNone Method = iota
	// MethodSession is a session access token: the cookie, or a JWT sent as
	// Bearer under WithBearerSession.
	MethodSession
	// MethodPAT is a personal access token sent as Bearer.
	MethodPAT
)

const msgImpersonating = "not allowed while impersonating"

// Method is how a request authenticated.
type Method uint8

// String implements fmt.Stringer.
func (m Method) String() string {
	if m == MethodSession {
		return "session"
	}
	if m == MethodPAT {
		return "pat"
	}

	return "none"
}

// AuthMethod returns how RequireAuth authenticated this request, MethodNone
// when the route did not run behind it. It reads only the unexported typed
// key; a string key cannot set the method.
func AuthMethod(c *gin.Context) Method {
	v, ok := c.Get(methodCtxKey)
	if !ok {
		return MethodNone
	}
	m, _ := v.(Method)

	return m
}

// RequireSession returns a middleware that rejects requests authenticated with
// a personal access token, for endpoints a PAT must never reach (password
// change, PAT management). It must run behind RequireAuth: without it the
// request is answered with the unauthorized response. A PAT is a 403, see
// WithForbidden. Only WithUnauthorized, WithForbidden and WithProblem apply.
func RequireSession(opts ...Option) gin.HandlerFunc {
	cfg := newConfig(opts)

	return func(c *gin.Context) {
		method := AuthMethod(c)
		if method == MethodSession {
			c.Next()

			return
		}
		if method == MethodNone {
			cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)

			return
		}
		cfg.deny(c, cfg.forbidden, http.StatusForbidden, msgSessionRequired)
	}
}

// RejectImpersonation returns a middleware, to run behind RequireAuth, that
// answers 403 when the request carries an impersonation token (claims with an
// Actor, the "act" claim): an administrator acting as a user. Mount it on the
// routes identity can only guard by user id and so cannot refuse itself:
// password change, TOTP setup, passkey registration and deletion, and every
// other route that changes how the user signs in. The routes that take claims
// (the *Fresh methods, linking and unlinking, email change) already refuse an
// impersonation with auth.ErrImpersonated, which ErrorProblem maps to 403.
//
// Without RequireAuth it answers the unauthorized response. Only
// WithUnauthorized, WithForbidden and WithProblem apply.
func RejectImpersonation(opts ...Option) gin.HandlerFunc {
	cfg := newConfig(opts)

	return func(c *gin.Context) {
		claims, ok := Claims(c)
		if !ok {
			cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)

			return
		}
		if claims.Actor != "" {
			cfg.deny(c, cfg.forbidden, http.StatusForbidden, msgImpersonating)

			return
		}
		c.Next()
	}
}
