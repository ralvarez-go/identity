package webauthn

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/scope"
)

// ErrRelyingPartyUnknown is returned by Router when the context names an
// application it has no relying party for, or names none and it has no default.
var ErrRelyingPartyUnknown = errors.New("webauthn: no relying party for the application on the context")

var (
	_ auth.ContextWebAuthnPort   = (*Router)(nil)
	_ auth.WebAuthnPort          = (*Router)(nil)
	_ auth.DiscoverableLoginPort = (*Router)(nil)
)

// RouterConfig configures a Router: one relying party per application, plus an
// optional default for a context that carries no application.
type RouterConfig struct {
	// Default serves a context with no application (a single-pool deployment).
	// Nil refuses such a call with ErrRelyingPartyUnknown.
	Default *Adapter
	// ByID maps an application id (scope.ApplicationID) to its relying party.
	ByID map[string]*Adapter
	// ByCode maps an application code (scope.ApplicationCode) to its relying
	// party, for a deployment that scopes by code only.
	ByCode map[string]*Adapter
}

// Router implements auth.ContextWebAuthnPort by picking the relying party from
// the application on the request context. Each application keeps its own RP ID
// and origins, so a browser credential registered for one is not accepted by
// another; the ceremony begun at one application fails verification at another
// (the RP ID differs) and an application with no relying party is refused
// outright.
type Router struct {
	defaultRP *Adapter
	byID      map[string]*Adapter
	byCode    map[string]*Adapter
}

// NewRouter validates cfg and returns the router. At least one relying party
// (a default or one mapping) is required.
func NewRouter(cfg RouterConfig) (*Router, error) {
	if cfg.Default == nil && len(cfg.ByID) == 0 && len(cfg.ByCode) == 0 {
		return nil, fmt.Errorf("%w: no relying party configured", ErrConfig)
	}

	return &Router{
		defaultRP: cfg.Default,
		byID:      copyAdapters(cfg.ByID),
		byCode:    copyAdapters(cfg.ByCode),
	}, nil
}

// pick returns the relying party for the context: the application's, or the
// default when the call carries no application.
func (r *Router) pick(ctx context.Context) (*Adapter, error) {
	if !scope.HasApplication(ctx) {
		if r.defaultRP == nil {
			return nil, ErrRelyingPartyUnknown
		}

		return r.defaultRP, nil
	}
	id, code := scope.ApplicationID(ctx), scope.ApplicationCode(ctx)
	if rp, ok := r.byID[id]; ok {
		return rp, nil
	}
	if rp, ok := r.byCode[code]; ok {
		return rp, nil
	}

	return nil, fmt.Errorf("%w: application %s", ErrRelyingPartyUnknown, id)
}

// BeginRegistration implements auth.WebAuthnPort with the default relying
// party. A multi-pool deployment uses the Ctx methods.
func (r *Router) BeginRegistration(
	userID, userName, userDisplayName string, existing []auth.Credential,
) ([]byte, auth.RegistrationCeremony, error) {
	return r.registration(context.Background(), userID, userName, userDisplayName, existing)
}

// FinishRegistration implements auth.WebAuthnPort with the default relying
// party.
func (r *Router) FinishRegistration(
	ceremony auth.RegistrationCeremony, attestationResponse []byte,
) (auth.Credential, error) {
	return r.finishRegistration(context.Background(), ceremony, attestationResponse)
}

// BeginLogin implements auth.WebAuthnPort with the default relying party.
func (r *Router) BeginLogin(
	userID string, credentials []auth.Credential,
) ([]byte, auth.LoginCeremony, error) {
	return r.login(context.Background(), userID, credentials)
}

// FinishLogin implements auth.WebAuthnPort with the default relying party.
func (r *Router) FinishLogin(
	ceremony auth.LoginCeremony, credentials []auth.Credential, assertionResponse []byte,
) (credentialID string, newSignCount uint32, err error) {
	return r.finishLogin(context.Background(), ceremony, credentials, assertionResponse)
}

// BeginRegistrationCtx implements auth.ContextWebAuthnPort.
func (r *Router) BeginRegistrationCtx(
	ctx context.Context, userID, userName, userDisplayName string, existing []auth.Credential,
) ([]byte, auth.RegistrationCeremony, error) {
	return r.registration(ctx, userID, userName, userDisplayName, existing)
}

// FinishRegistrationCtx implements auth.ContextWebAuthnPort.
func (r *Router) FinishRegistrationCtx(
	ctx context.Context, ceremony auth.RegistrationCeremony, attestationResponse []byte,
) (auth.Credential, error) {
	return r.finishRegistration(ctx, ceremony, attestationResponse)
}

// BeginLoginCtx implements auth.ContextWebAuthnPort.
func (r *Router) BeginLoginCtx(
	ctx context.Context, userID string, credentials []auth.Credential,
) ([]byte, auth.LoginCeremony, error) {
	return r.login(ctx, userID, credentials)
}

// FinishLoginCtx implements auth.ContextWebAuthnPort.
func (r *Router) FinishLoginCtx(
	ctx context.Context, ceremony auth.LoginCeremony, credentials []auth.Credential, assertionResponse []byte,
) (credentialID string, newSignCount uint32, err error) {
	return r.finishLogin(ctx, ceremony, credentials, assertionResponse)
}

// FinishLoginVerified implements auth.VerifiedLoginPort with the context's
// relying party.
func (r *Router) FinishLoginVerified(
	ctx context.Context, ceremony auth.LoginCeremony, credentials []auth.Credential, assertionResponse []byte,
) (credentialID string, newSignCount uint32, userVerified bool, err error) {
	rp, err := r.pick(ctx)
	if err != nil {
		return "", 0, false, err
	}

	return rp.FinishLoginVerified(ctx, ceremony, credentials, assertionResponse)
}

// BeginDiscoverableLogin implements auth.DiscoverableLoginPort with the default
// relying party. A context-scoped caller cannot use it; a deployment that wants
// usernameless passkeys per application serves it from its own tenant-resolved
// path until the context-aware variant lands.
func (r *Router) BeginDiscoverableLogin() ([]byte, auth.LoginCeremony, error) {
	if r.defaultRP == nil {
		return nil, auth.LoginCeremony{}, ErrRelyingPartyUnknown
	}

	return r.defaultRP.BeginDiscoverableLogin()
}

// FinishDiscoverableLogin implements auth.DiscoverableLoginPort with the
// default relying party.
func (r *Router) FinishDiscoverableLogin(
	ceremony auth.LoginCeremony, assertionResponse []byte, resolve auth.UserHandleResolver,
) (userID, credentialID string, newSignCount uint32, err error) {
	if r.defaultRP == nil {
		return "", "", 0, ErrRelyingPartyUnknown
	}

	return r.defaultRP.FinishDiscoverableLogin(ceremony, assertionResponse, resolve)
}

func (r *Router) registration(
	ctx context.Context,
	userID, userName, userDisplayName string,
	existing []auth.Credential,
) ([]byte, auth.RegistrationCeremony, error) {
	rp, err := r.pick(ctx)
	if err != nil {
		return nil, auth.RegistrationCeremony{}, err
	}

	return rp.BeginRegistration(userID, userName, userDisplayName, existing)
}

func (r *Router) finishRegistration(
	ctx context.Context, ceremony auth.RegistrationCeremony, attestationResponse []byte,
) (auth.Credential, error) {
	rp, err := r.pick(ctx)
	if err != nil {
		return auth.Credential{}, err
	}

	return rp.FinishRegistration(ceremony, attestationResponse)
}

func (r *Router) login(
	ctx context.Context, userID string, credentials []auth.Credential,
) ([]byte, auth.LoginCeremony, error) {
	rp, err := r.pick(ctx)
	if err != nil {
		return nil, auth.LoginCeremony{}, err
	}

	return rp.BeginLogin(userID, credentials)
}

func (r *Router) finishLogin(
	ctx context.Context,
	ceremony auth.LoginCeremony,
	credentials []auth.Credential,
	assertionResponse []byte,
) (credentialID string, newSignCount uint32, err error) {
	rp, err := r.pick(ctx)
	if err != nil {
		return "", 0, err
	}

	return rp.FinishLogin(ceremony, credentials, assertionResponse)
}

// copyAdapters returns a copy of m, so a caller cannot mutate the router's
// routing table after construction.
func copyAdapters(m map[string]*Adapter) map[string]*Adapter {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]*Adapter, len(m))
	maps.Copy(out, m)

	return out
}
