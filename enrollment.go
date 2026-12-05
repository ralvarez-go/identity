package identity

import (
	"context"
	"fmt"

	"go.ralva.dev/identity/v3/auth"
)

// The methods in this file add a way to sign in, which outlives the session that
// adds it: a stolen session must not be able to. They take the caller's claims
// and require a session whose last authentication is within
// Config.FreshAgeEnrollment. A stale session, a personal access token and claims
// with no authentication time are auth.ErrStaleSession; an impersonation is
// auth.ErrImpersonated. Prefer them over the variants that take a user id.

// GenerateTOTPFresh is GenerateTOTP for the signed-in user in claims.
func (a *Service) GenerateTOTPFresh(ctx context.Context, claims auth.Claims) (auth.TOTPSetup, error) {
	if err := a.requireEnrollment(claims); err != nil {
		return auth.TOTPSetup{}, fmt.Errorf("app: generate TOTP: %w", err)
	}

	return a.GenerateTOTP(ctx, claims.UserID)
}

// EnableTOTPFresh is EnableTOTP for the signed-in user in claims.
func (a *Service) EnableTOTPFresh(ctx context.Context, claims auth.Claims, code string) error {
	if err := a.requireEnrollment(claims); err != nil {
		return fmt.Errorf("app: enable TOTP: %w", err)
	}

	return a.EnableTOTP(ctx, claims.UserID, code)
}

// BeginWebAuthnRegistrationFresh is BeginWebAuthnRegistration for the signed-in
// user in claims.
func (a *Service) BeginWebAuthnRegistrationFresh(
	ctx context.Context, claims auth.Claims,
) ([]byte, auth.RegistrationCeremony, error) {
	if err := a.requireEnrollment(claims); err != nil {
		return nil, auth.RegistrationCeremony{}, fmt.Errorf("app: begin webauthn registration: %w", err)
	}

	return a.BeginWebAuthnRegistration(ctx, claims.UserID)
}

// FinishWebAuthnRegistrationFresh is FinishWebAuthnRegistrationFor for the
// signed-in user in claims.
func (a *Service) FinishWebAuthnRegistrationFresh(
	ctx context.Context,
	claims auth.Claims,
	ceremony auth.RegistrationCeremony,
	attestationResponse []byte,
) error {
	if err := a.requireEnrollment(claims); err != nil {
		return fmt.Errorf("app: finish webauthn registration: %w", err)
	}

	return a.FinishWebAuthnRegistrationFor(ctx, claims.UserID, ceremony, attestationResponse)
}

// requireEnrollment is auth.RequireFresh with the enrollment window, refusing a
// credential that was never an authentication even when the window is disabled.
func (a *Service) requireEnrollment(claims auth.Claims) error {
	if err := auth.RequireFresh(claims, a.cfg.FreshAgeEnrollment); err != nil {
		return fmt.Errorf("require fresh session: %w", err)
	}
	if claims.UserID == "" || claims.AuthTime.IsZero() || claims.Scopes != nil {
		return auth.ErrStaleSession
	}

	return nil
}
