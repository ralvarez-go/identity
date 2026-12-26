package gin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// PathPasskeyLogin begins a passkey sign-in with no email.
	PathPasskeyLogin = "/passkey/login"
	// PathPasskeyLoginFinish completes it.
	PathPasskeyLoginFinish = "/passkey/login/finish" //nolint:gosec // HTTP route path, not a credential
)

// PasskeyLogin is the slice of identity's *Service the passkey routes need.
// *identity.Service satisfies it.
type PasskeyLogin interface {
	BeginDiscoverableWebAuthnLogin(ctx context.Context) ([]byte, identityauth.LoginCeremony, error)
	FinishDiscoverableWebAuthnLogin(
		ctx context.Context,
		ceremony identityauth.LoginCeremony,
		assertionResponse []byte,
		device identityauth.DeviceInfo,
	) (identityauth.Result, error)
}

// ceremonyWire is a login ceremony as it travels to the browser and back: the id
// alone when identity keeps the ceremony server-side, the state with its expiry
// and signature when it does not.
type ceremonyWire struct {
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	ID        string    `json:"id,omitempty"`
	State     []byte    `json:"state,omitempty"`
	Signature []byte    `json:"signature,omitempty"`
}

// passkeyOptionsBody is what a passkey begin step answers: the options for
// navigator.credentials.create() or .get() and the ceremony to send back with
// the credential.
type passkeyOptionsBody struct {
	Options  json.RawMessage `json:"options"`
	Ceremony ceremonyWire    `json:"ceremony"`
}

// passkeyCredentialBody is what a passkey finish step accepts: the ceremony the
// begin step answered with and the credential the browser produced.
type passkeyCredentialBody struct {
	Ceremony   ceremonyWire    `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
}

// PasskeyLoginRoutes mounts the usernameless passkey sign-in:
//
//	POST /passkey/login          (no body)                         200 {"options","ceremony"}
//	POST /passkey/login/finish   {"ceremony","credential"}         200 {"user"}, session cookies
//
// The browser passes options to navigator.credentials.get() (the options name no
// allowed credential, so it offers the passkeys it holds for the site), then
// posts the ceremony it was given and the credential it got back. The ceremony is
// single-use. A passkey with user verification is a complete proof, so there is
// no second-factor step, and the answer is the same as the other sign-ins: the
// session cookies and the user.
//
// The credentials must have been registered as discoverable
// (auth/webauthn Config.ResidentKey). The routes are unauthenticated and set
// cookies, so mount them on a group with RequireSameOrigin and rate-limit them
// by IP. Errors go through AbortError with Options.
type PasskeyLoginRoutes struct {
	Service PasskeyLogin
	// Options are passed to AbortError for every error response.
	Options []Option
	// Cookies writes the session cookies of a finished sign-in.
	Cookies Cookies
}

// Register mounts both routes on g. It fails with ErrRoutesConfig when there is
// no service, and with ErrCookiesConfig for cookies browsers would reject.
func (r PasskeyLoginRoutes) Register(g gin.IRoutes) error {
	if r.Service == nil {
		return fmt.Errorf("%w: no passkey service", ErrRoutesConfig)
	}
	if err := r.Cookies.Validate(); err != nil {
		return err
	}
	g.POST(PathPasskeyLogin, r.begin)
	g.POST(PathPasskeyLoginFinish, r.finish)

	return nil
}

func (r PasskeyLoginRoutes) begin(c *gin.Context) {
	options, ceremony, err := r.Service.BeginDiscoverableWebAuthnLogin(c.Request.Context())
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, passkeyOptionsBody{
		Options: options,
		Ceremony: ceremonyWire{
			ID: ceremony.ID, State: ceremony.State, ExpiresAt: ceremony.ExpiresAt, Signature: ceremony.Signature,
		},
	})
}

func (r PasskeyLoginRoutes) finish(c *gin.Context) {
	cfg := newConfig(r.Options)
	var body passkeyCredentialBody
	if !decodeBody(c, &cfg, &body) {
		return
	}
	if len(body.Credential) == 0 {
		cfg.respond(c, http.StatusBadRequest, msgBadRequest)

		return
	}
	ceremony := identityauth.LoginCeremony{
		ID: body.Ceremony.ID, State: body.Ceremony.State,
		ExpiresAt: body.Ceremony.ExpiresAt, Signature: body.Ceremony.Signature,
	}
	res, err := r.Service.FinishDiscoverableWebAuthnLogin(c.Request.Context(), ceremony, body.Credential, DeviceInfo(c))
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	respondSignIn(c, r.Cookies, res, r.Options)
}
