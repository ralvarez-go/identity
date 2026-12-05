package gin

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// PathPasskeys lists the signed-in user's passkeys.
	PathPasskeys = "/passkeys"
	// PathPasskey deletes one of them, by credential id.
	PathPasskey = "/passkeys/:id"
	// PathPasskeyRegistration begins a registration.
	PathPasskeyRegistration = "/passkeys/registration"
	// PathPasskeyRegistrationFinish completes it.
	PathPasskeyRegistrationFinish = "/passkeys/registration/finish"
)

// PasskeyEnrollment starts and finishes a passkey registration for the
// signed-in user. *identity.Service satisfies it.
type PasskeyEnrollment interface {
	BeginWebAuthnRegistration(ctx context.Context, userID string) ([]byte, identityauth.RegistrationCeremony, error)
	FinishWebAuthnRegistrationFor(
		ctx context.Context,
		userID string,
		ceremony identityauth.RegistrationCeremony,
		attestationResponse []byte,
	) error
}

// PasskeyFreshEnrollment is what PasskeyRoutes also asks of its Enrollment: the
// registration that takes the caller's claims and refuses a stale session.
// *identity.Service satisfies it.
type PasskeyFreshEnrollment interface {
	BeginWebAuthnRegistrationFresh(
		ctx context.Context, claims identityauth.Claims,
	) ([]byte, identityauth.RegistrationCeremony, error)
	FinishWebAuthnRegistrationFresh(
		ctx context.Context,
		claims identityauth.Claims,
		ceremony identityauth.RegistrationCeremony,
		attestationResponse []byte,
	) error
}

// PasskeyManagement lists and deletes the signed-in user's passkeys.
// *identity.Service satisfies it.
type PasskeyManagement interface {
	ListWebAuthnCredentials(ctx context.Context, userID string) ([]identityauth.Credential, error)
	DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error
}

// passkeyBody is one registered passkey as the list route returns it. The
// public key and the signature counter stay on the server.
type passkeyBody struct {
	CreatedAt  time.Time `json:"created_at"`
	ID         string    `json:"id"`
	Transports []string  `json:"transports"`
}

// passkeysBody is what the list route answers. The slice is never nil, so an
// empty list is [] and not null.
type passkeysBody struct {
	Passkeys []passkeyBody `json:"passkeys"`
}

// PasskeyRoutes mounts the signed-in user's passkey management:
//
//	GET    /passkeys                       200 {"passkeys":[...]}
//	POST   /passkeys/registration          200 {"options","ceremony"}
//	POST   /passkeys/registration/finish   {"ceremony","credential"}  204
//	DELETE /passkeys/:id                   204
//
// Mount it behind RequireAuth, RequireSession (a personal access token must not
// manage sign-in methods), RejectImpersonation and RequireSameOrigin: adding or
// removing a passkey changes how the account signs in. The browser passes the
// options to navigator.credentials.create() and posts the credential it got
// back with the ceremony. Registering needs a fresh session: a stale one is a 401
// (auth.ErrStaleSession) and the front end asks the user to sign in again.
// Deleting the last way in is a 409
// (auth.ErrLastSignInMethod); a credential of another user is a 401
// (auth.ErrWebAuthnVerificationFailed). Errors go through AbortError with
// Options.
type PasskeyRoutes struct {
	// Enrollment registers a new passkey. It must also implement
	// PasskeyFreshEnrollment, which is what the routes call.
	Enrollment PasskeyEnrollment
	// Management lists and deletes the registered ones.
	Management PasskeyManagement
	// Options are passed to AbortError for every error response.
	Options []Option
}

// Register mounts the four routes on g. It fails with ErrRoutesConfig when
// either service is missing, or the enrollment cannot require a fresh session.
func (r PasskeyRoutes) Register(g gin.IRoutes) error {
	if r.Enrollment == nil {
		return fmt.Errorf("%w: no passkey enrollment service", ErrRoutesConfig)
	}
	fresh, ok := r.Enrollment.(PasskeyFreshEnrollment)
	if !ok {
		return fmt.Errorf("%w: the passkey enrollment service cannot require a fresh session", ErrRoutesConfig)
	}
	if r.Management == nil {
		return fmt.Errorf("%w: no passkey management service", ErrRoutesConfig)
	}
	g.GET(PathPasskeys, r.list)
	g.DELETE(PathPasskey, r.delete)
	g.POST(PathPasskeyRegistration, r.begin(fresh))
	g.POST(PathPasskeyRegistrationFinish, r.finish(fresh))

	return nil
}

func (r PasskeyRoutes) list(c *gin.Context) {
	claims, ok := sessionClaims(c, r.Options)
	if !ok {
		return
	}
	credentials, err := r.Management.ListWebAuthnCredentials(c.Request.Context(), claims.UserID)
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	out := make([]passkeyBody, 0, len(credentials))
	for _, credential := range credentials {
		transports := credential.Transports
		if transports == nil {
			transports = []string{}
		}
		out = append(out, passkeyBody{CreatedAt: credential.CreatedAt, ID: credential.ID, Transports: transports})
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, passkeysBody{Passkeys: out})
}

func (r PasskeyRoutes) delete(c *gin.Context) {
	claims, ok := sessionClaims(c, r.Options)
	if !ok {
		return
	}
	err := r.Management.DeleteWebAuthnCredential(c.Request.Context(), claims.UserID, c.Param("id"))
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	c.Status(http.StatusNoContent)
}

func (r PasskeyRoutes) begin(fresh PasskeyFreshEnrollment) gin.HandlerFunc {
	return func(c *gin.Context) {
		r.beginRegistration(c, fresh)
	}
}

func (r PasskeyRoutes) finish(fresh PasskeyFreshEnrollment) gin.HandlerFunc {
	return func(c *gin.Context) {
		r.finishRegistration(c, fresh)
	}
}

func (r PasskeyRoutes) beginRegistration(c *gin.Context, fresh PasskeyFreshEnrollment) {
	claims, ok := sessionClaims(c, r.Options)
	if !ok {
		return
	}
	options, ceremony, err := fresh.BeginWebAuthnRegistrationFresh(c.Request.Context(), claims)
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

func (r PasskeyRoutes) finishRegistration(c *gin.Context, fresh PasskeyFreshEnrollment) {
	claims, ok := sessionClaims(c, r.Options)
	if !ok {
		return
	}
	cfg := newConfig(r.Options)
	var body passkeyCredentialBody
	if !decodeBody(c, &cfg, &body) {
		return
	}
	if len(body.Credential) == 0 {
		cfg.respond(c, http.StatusBadRequest, msgBadRequest)

		return
	}
	ceremony := identityauth.RegistrationCeremony{
		ID: body.Ceremony.ID, State: body.Ceremony.State,
		ExpiresAt: body.Ceremony.ExpiresAt, Signature: body.Ceremony.Signature,
	}
	err := fresh.FinishWebAuthnRegistrationFresh(c.Request.Context(), claims, ceremony, body.Credential)
	if err != nil {
		AbortError(c, err, r.Options...)

		return
	}
	c.Status(http.StatusNoContent)
}
