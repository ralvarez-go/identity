package identity

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

// BeginWebAuthnRegistration starts an enrollment ceremony for an
// already-authenticated userID, using the account's email/name to populate
// the platform authenticator's prompt.
func (a *Service) BeginWebAuthnRegistration(
	ctx context.Context,
	userID string,
) ([]byte, auth.RegistrationCeremony, error) {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return nil, auth.RegistrationCeremony{}, fmt.Errorf("app: begin webauthn registration: get user: %w", err)
	}
	options, ceremony, err := a.authn.BeginWebAuthnRegistration(ctx, userID, u.Email.String(), displayName(u))
	if err != nil {
		return nil, auth.RegistrationCeremony{}, fmt.Errorf("app: begin webauthn registration: %w", err)
	}
	return options, ceremony, nil
}

// FinishWebAuthnRegistration verifies attestationResponse against ceremony
// and, on success, persists the new credential.
//
// Deprecated: use FinishWebAuthnRegistrationFor, which also checks that the
// ceremony belongs to the authenticated user.
func (a *Service) FinishWebAuthnRegistration(
	ctx context.Context,
	ceremony auth.RegistrationCeremony,
	attestationResponse []byte,
) error {
	if err := a.authn.FinishWebAuthnRegistration(ctx, ceremony, attestationResponse); err != nil {
		return fmt.Errorf("app: finish webauthn registration: %w", err)
	}
	return nil
}

// FinishWebAuthnRegistrationFor is FinishWebAuthnRegistration requiring the
// ceremony to belong to userID, the authenticated user. A mismatch (or an
// empty userID) yields auth.ErrCeremonyUserMismatch. It returns
// auth.ErrUnsupported when the configured authenticator predates the
// user-bound API.
func (a *Service) FinishWebAuthnRegistrationFor(
	ctx context.Context,
	userID string,
	ceremony auth.RegistrationCeremony,
	attestationResponse []byte,
) error {
	f, ok := a.authn.(auth.WebAuthnEnrollerFor)
	if !ok {
		return auth.ErrUnsupported
	}
	if err := f.FinishWebAuthnRegistrationFor(ctx, userID, ceremony, attestationResponse); err != nil {
		return fmt.Errorf("app: finish webauthn registration: %w", err)
	}
	return nil
}

// ListWebAuthnCredentials returns every credential registered for userID, for
// account-settings display.
func (a *Service) ListWebAuthnCredentials(ctx context.Context, userID string) ([]auth.Credential, error) {
	creds, err := a.authn.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("app: list webauthn credentials: %w", err)
	}
	return creds, nil
}

// DeleteWebAuthnCredential removes one of userID's registered credentials. It
// returns auth.ErrLastSignInMethod when the credential is the user's only way
// to sign in (no password, no other passkey, no linked account); a user with a
// password is never refused.
func (a *Service) DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error {
	if err := a.guardLastPasskey(ctx, userID); err != nil {
		return fmt.Errorf("app: delete webauthn credential: %w", err)
	}
	if err := a.authn.DeleteWebAuthnCredential(ctx, userID, credentialID); err != nil {
		return fmt.Errorf("app: delete webauthn credential: %w", err)
	}
	return nil
}

// BeginWebAuthnLogin starts a login ceremony for the account identified by
// emailAddr. Returns auth.ErrInvalidCredentials when no account matches, and
// auth.ErrCredentialNotFound when the account has no registered credentials.
func (a *Service) BeginWebAuthnLogin(ctx context.Context, emailAddr string) ([]byte, auth.LoginCeremony, error) {
	options, ceremony, err := a.authn.BeginWebAuthnLogin(ctx, emailAddr)
	if err != nil {
		return nil, auth.LoginCeremony{}, fmt.Errorf("app: begin webauthn login: %w", err)
	}
	return options, ceremony, nil
}

// FinishWebAuthnLogin verifies assertionResponse against ceremony and, on
// success, issues a TokenPair the same way Login does — WebAuthn only
// replaces how the user proves identity.
//
// Deprecated: use FinishWebAuthnLoginFor, which can check that the ceremony
// belongs to the expected user.
func (a *Service) FinishWebAuthnLogin(
	ctx context.Context,
	ceremony auth.LoginCeremony,
	assertionResponse []byte,
	device auth.DeviceInfo,
) (auth.Result, error) {
	result, err := a.authn.FinishWebAuthnLogin(ctx, ceremony, assertionResponse, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: finish webauthn login: %w", err)
	}
	a.fireAfterLogin(ctx, result, "", device, false)

	return result, nil
}

// FinishWebAuthnLoginFor is FinishWebAuthnLogin requiring the ceremony to
// belong to expectedUserID, rejecting a mismatch with
// auth.ErrCeremonyUserMismatch. expectedUserID may be empty for discoverable
// (usernameless) flows, which skips the comparison. It returns
// auth.ErrUnsupported when the configured authenticator predates the
// user-bound API.
func (a *Service) FinishWebAuthnLoginFor(
	ctx context.Context,
	expectedUserID string,
	ceremony auth.LoginCeremony,
	assertionResponse []byte,
	device auth.DeviceInfo,
) (auth.Result, error) {
	f, ok := a.authn.(auth.WebAuthnAuthenticatorFor)
	if !ok {
		return auth.Result{}, auth.ErrUnsupported
	}
	result, err := f.FinishWebAuthnLoginFor(ctx, expectedUserID, ceremony, assertionResponse, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: finish webauthn login: %w", err)
	}
	a.fireAfterLogin(ctx, result, "", device, false)

	return result, nil
}

// BeginDiscoverableWebAuthnLogin starts a passkey sign-in with no email: the
// browser offers the passkeys it holds for this site and the user picks one. It
// needs credentials registered as discoverable (webauthn.Config.ResidentKey)
// and always requires user verification. It returns auth.ErrUnsupported when
// the configured authenticator or WebAuthn adapter cannot do it.
func (a *Service) BeginDiscoverableWebAuthnLogin(ctx context.Context) ([]byte, auth.LoginCeremony, error) {
	d, ok := a.authn.(auth.DiscoverableWebAuthnAuthenticator)
	if !ok {
		return nil, auth.LoginCeremony{}, auth.ErrUnsupported
	}
	options, ceremony, err := d.BeginDiscoverableWebAuthnLogin(ctx)
	if err != nil {
		return nil, auth.LoginCeremony{}, fmt.Errorf("app: begin discoverable webauthn login: %w", err)
	}

	return options, ceremony, nil
}

// FinishDiscoverableWebAuthnLogin verifies the assertion, learns the user from
// it and issues a TokenPair the way FinishWebAuthnLogin does. A passkey with
// user verification is a complete proof, so a second factor is not asked for.
// Any failure to prove the credential is auth.ErrWebAuthnVerificationFailed; an
// account that cannot sign in is auth.ErrUserInactive, said only once the
// assertion checked out. Like the other passkey login it fires the After-login
// hooks once the pair is issued.
func (a *Service) FinishDiscoverableWebAuthnLogin(
	ctx context.Context,
	ceremony auth.LoginCeremony,
	assertionResponse []byte,
	device auth.DeviceInfo,
) (auth.Result, error) {
	d, ok := a.authn.(auth.DiscoverableWebAuthnAuthenticator)
	if !ok {
		return auth.Result{}, auth.ErrUnsupported
	}
	result, err := d.FinishDiscoverableWebAuthnLogin(ctx, ceremony, assertionResponse, device)
	if err != nil {
		return auth.Result{}, fmt.Errorf("app: finish discoverable webauthn login: %w", err)
	}
	a.fireAfterLogin(ctx, result, "", device, false)

	return result, nil
}

// displayName prefers the account's name, falling back to its email when no
// name has been set.
func displayName(u user.User) string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email.String()
}
