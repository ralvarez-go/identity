package auth

import "context"

// ContextWebAuthnPort is an OPTIONAL extension of WebAuthnPort whose methods
// receive the request context. A service hosting several relying parties (one
// per application, each with its own RP ID and origins) uses it to pick the
// relying party from the scope on the context, which the plain port cannot see.
// The service type-asserts the configured WebAuthnPort; one that does not
// implement it keeps the context-free methods.
//
//nolint:interfacebloat // the four ceremony steps, mirroring the plain port's two halves
type ContextWebAuthnPort interface {
	// BeginRegistrationCtx is BeginRegistration with the request context.
	BeginRegistrationCtx(
		ctx context.Context, userID, userName, userDisplayName string, existing []Credential,
	) (options []byte, ceremony RegistrationCeremony, err error)

	// FinishRegistrationCtx is FinishRegistration with the request context.
	FinishRegistrationCtx(
		ctx context.Context, ceremony RegistrationCeremony, attestationResponse []byte,
	) (Credential, error)

	// BeginLoginCtx is BeginLogin with the request context.
	BeginLoginCtx(
		ctx context.Context, userID string, credentials []Credential,
	) (options []byte, ceremony LoginCeremony, err error)

	// FinishLoginCtx is FinishLogin with the request context.
	FinishLoginCtx(
		ctx context.Context, ceremony LoginCeremony, credentials []Credential, assertionResponse []byte,
	) (credentialID string, newSignCount uint32, err error)
}

// beginRegistration calls the context-aware port when there is one.
//
//nolint:wrapcheck // the port's error is returned to the caller unchanged
func (s *Service) beginRegistration(
	ctx context.Context, userID, userName, userDisplayName string, existing []Credential,
) ([]byte, RegistrationCeremony, error) {
	if p, ok := s.webauthn.(ContextWebAuthnPort); ok {
		return p.BeginRegistrationCtx(
			ctx,
			userID,
			userName,
			userDisplayName,
			existing,
		)
	}

	return s.webauthn.BeginRegistration(
		userID,
		userName,
		userDisplayName,
		existing,
	)
}

// finishRegistration calls the context-aware port when there is one.
//
//nolint:wrapcheck // the port's error is returned to the caller unchanged
func (s *Service) finishRegistration(
	ctx context.Context, ceremony RegistrationCeremony, attestationResponse []byte,
) (Credential, error) {
	if p, ok := s.webauthn.(ContextWebAuthnPort); ok {
		return p.FinishRegistrationCtx(
			ctx,
			ceremony,
			attestationResponse,
		)
	}

	return s.webauthn.FinishRegistration(
		ceremony,
		attestationResponse,
	)
}

// beginLogin calls the context-aware port when there is one.
//
//nolint:wrapcheck // the port's error is returned to the caller unchanged
func (s *Service) beginLogin(
	ctx context.Context, userID string, credentials []Credential,
) ([]byte, LoginCeremony, error) {
	if p, ok := s.webauthn.(ContextWebAuthnPort); ok {
		return p.BeginLoginCtx(ctx, userID, credentials)
	}

	return s.webauthn.BeginLogin(userID, credentials)
}

// verifyLogin finishes an assertion and reports whether it verified the user,
// which only a VerifiedLoginPort can say.
//
//nolint:wrapcheck // the port's error is returned to the caller unchanged
func (s *Service) verifyLogin(
	ctx context.Context, ceremony LoginCeremony, credentials []Credential, assertionResponse []byte,
) (credentialID string, newSignCount uint32, userVerified bool, err error) {
	if p, ok := s.webauthn.(VerifiedLoginPort); ok {
		return p.FinishLoginVerified(ctx, ceremony, credentials, assertionResponse)
	}
	credentialID, newSignCount, err = s.finishLogin(ctx, ceremony, credentials, assertionResponse)

	return credentialID, newSignCount, false, err
}

// finishLogin calls the context-aware port when there is one.
//
//nolint:wrapcheck // the port's error is returned to the caller unchanged
func (s *Service) finishLogin(
	ctx context.Context, ceremony LoginCeremony, credentials []Credential, assertionResponse []byte,
) (credentialID string, newSignCount uint32, err error) {
	if p, ok := s.webauthn.(ContextWebAuthnPort); ok {
		return p.FinishLoginCtx(
			ctx,
			ceremony,
			credentials,
			assertionResponse,
		)
	}

	return s.webauthn.FinishLogin(
		ceremony,
		credentials,
		assertionResponse,
	)
}
