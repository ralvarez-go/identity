package gin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// maxBodyBytes bounds a request body the route sets decode; every body
	// they accept is a few short fields.
	maxBodyBytes = 4 << 10

	msgBadRequest = "invalid request"
)

// ErrRoutesConfig is returned, wrapped, by a route set's Register for a
// configuration that cannot serve: no service, or no flow chosen.
var ErrRoutesConfig = errors.New("identitygin: invalid routes config")

// signInUser is the user a completed sign-in answers with.
type signInUser struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	// MustChangePassword asks the client to send the user through the password
	// change before anything else. It is set by identity's background breach
	// re-check (WithPasswordRecheck), so it usually appears on a later sign-in.
	MustChangePassword bool `json:"must_change_password"`
}

// signInResponse is the body of a finished sign-in. The tokens travel in the
// cookies, never in the body; a user with a second factor gets only the
// pre-auth token to hand to the two-factor step.
type signInResponse struct {
	User         *signInUser `json:"user,omitempty"`
	PreAuthToken string      `json:"pre_auth_token,omitempty"`
	NeedsTwoFA   bool        `json:"needs_two_fa"`
}

// sessionClaims reads the claims RequireAuth stored, answering 401 when the
// route is not behind it.
func sessionClaims(c *gin.Context, opts []Option) (identityauth.Claims, bool) {
	claims, ok := Claims(c)
	if !ok {
		cfg := newConfig(opts)
		cfg.deny(c, cfg.unauthorized, http.StatusUnauthorized, msgUnauthorized)
	}

	return claims, ok
}

// decodeBody reads the JSON body into dst, bounded and strict (unknown fields
// are refused). It answers 400 and reports false on any failure.
func decodeBody(c *gin.Context, cfg *config, dst any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBodyBytes)
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		cfg.respond(c, http.StatusBadRequest, msgBadRequest)

		return false
	}

	return true
}

// respondSignIn answers a sign-in that produced res: 200 with the pre-auth
// token for a user who still owes a second factor, otherwise the session
// cookies and the user. The response is never cached.
func respondSignIn(c *gin.Context, cookies Cookies, res identityauth.Result, opts []Option) {
	c.Header("Cache-Control", "no-store")
	if res.NeedsTwoFA {
		c.JSON(http.StatusOK, signInResponse{NeedsTwoFA: true, PreAuthToken: res.PreAuthToken})

		return
	}
	if res.Pair == nil {
		AbortError(c, fmt.Errorf("%w: sign-in returned no tokens", ErrRoutesConfig), opts...)

		return
	}
	if err := cookies.CheckAccessToken(res.Pair.Access); err != nil {
		AbortError(c, err, opts...)

		return
	}
	cookies.Set(c, *res.Pair)
	body := signInResponse{}
	if res.User != nil {
		body.User = &signInUser{
			ID: res.User.ID, Email: res.User.Email, Name: res.User.Name,
			MustChangePassword: res.User.MustChangePassword,
		}
	}
	c.JSON(http.StatusOK, body)
}
