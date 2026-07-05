package app

import (
	"context"

	"github.com/ralvarezdev/identity/auth"
	"github.com/ralvarezdev/identity/user"
)

// BeginWebAuthnRegistration starts an enrollment ceremony for an
// already-authenticated userID, using the account's email/name to populate
// the platform authenticator's prompt.
func (a *App) BeginWebAuthnRegistration(ctx context.Context, userID string) ([]byte, auth.RegistrationCeremony, error) {
	u, err := a.users.GetByID(ctx, userID)
	if err != nil {
		return nil, auth.RegistrationCeremony{}, err
	}
	return a.authn.BeginWebAuthnRegistration(ctx, userID, u.Email.String(), displayName(u))
}

// FinishWebAuthnRegistration verifies attestationResponse against ceremony
// and, on success, persists the new credential.
func (a *App) FinishWebAuthnRegistration(
	ctx context.Context,
	ceremony auth.RegistrationCeremony,
	attestationResponse []byte,
) error {
	return a.authn.FinishWebAuthnRegistration(ctx, ceremony, attestationResponse)
}

// ListWebAuthnCredentials returns every credential registered for userID, for
// account-settings display.
func (a *App) ListWebAuthnCredentials(ctx context.Context, userID string) ([]auth.Credential, error) {
	return a.authn.ListWebAuthnCredentials(ctx, userID)
}

// DeleteWebAuthnCredential removes one of userID's registered credentials.
func (a *App) DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error {
	return a.authn.DeleteWebAuthnCredential(ctx, userID, credentialID)
}

// BeginWebAuthnLogin starts a login ceremony for the account identified by
// emailAddr. Returns auth.ErrInvalidCredentials when no account matches, and
// auth.ErrCredentialNotFound when the account has no registered credentials.
func (a *App) BeginWebAuthnLogin(ctx context.Context, emailAddr string) ([]byte, auth.LoginCeremony, error) {
	return a.authn.BeginWebAuthnLogin(ctx, emailAddr)
}

// FinishWebAuthnLogin verifies assertionResponse against ceremony and, on
// success, issues a TokenPair the same way Login does — WebAuthn only
// replaces how the user proves identity.
func (a *App) FinishWebAuthnLogin(
	ctx context.Context,
	ceremony auth.LoginCeremony,
	assertionResponse []byte,
	device auth.DeviceInfo,
) (auth.AuthResult, error) {
	return a.authn.FinishWebAuthnLogin(ctx, ceremony, assertionResponse, device)
}

// displayName prefers the account's name, falling back to its email when no
// name has been set.
func displayName(u user.User) string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email.String()
}
