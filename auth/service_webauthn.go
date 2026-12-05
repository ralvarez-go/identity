package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.ralva.dev/identity/v3/scope"
)

// BeginWebAuthnRegistration implements Authenticator. With Config
// .MaxCredentialsPerUser set, ErrTooManyCredentials is returned when the user
// is at the cap; with a CeremonyStore the returned ceremony carries an ID.
func (s *Service) BeginWebAuthnRegistration(
	ctx context.Context,
	userID, userName, userDisplayName string,
) ([]byte, RegistrationCeremony, error) {
	if err := s.checkCeremonyConfig(); err != nil {
		return nil, RegistrationCeremony{}, err
	}
	s.warnWebAuthnWithoutCeremonies()
	existing, err := s.credentials.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, RegistrationCeremony{}, fmt.Errorf("auth: list credentials for registration: %w", err)
	}
	if s.atCredentialCap(len(existing)) {
		return nil, RegistrationCeremony{}, ErrTooManyCredentials
	}
	options, ceremony, err := s.beginRegistration(ctx, userID, userName, userDisplayName, existing)
	if err != nil {
		return nil, RegistrationCeremony{}, fmt.Errorf("auth: begin webauthn registration: %w", err)
	}
	ceremony.PoolID, ceremony.AppID = scope.Pool(ctx), scope.ApplicationID(ctx)
	if s.ceremonies != nil {
		ceremony.ID = ceremonyIDPrefixRegister + generateToken(TokenLength)
		if err = s.saveCeremony(ctx, ceremony.ID, ceremony.UserID, ceremony.State); err != nil {
			return nil, RegistrationCeremony{}, fmt.Errorf("auth: save webauthn ceremony: %w", err)
		}
	} else if s.ceremonySigningActive() {
		ceremony.ExpiresAt = s.ceremonyExpiry()
		ceremony.Signature = s.signCeremony(
			ctx,
			ceremonyKindRegister,
			ceremony.UserID,
			ceremony.State,
			ceremony.ExpiresAt,
		)
	}
	return options, ceremony, nil
}

func (s *Service) atCredentialCap(n int) bool {
	return s.cfg.MaxCredentialsPerUser > 0 && n >= s.cfg.MaxCredentialsPerUser
}

// takeCeremony consumes a stored ceremony by id, enforcing single use and the
// expected kind prefix. Missing/expired/consumed maps to
// ErrWebAuthnVerificationFailed.
func (s *Service) takeCeremony(
	ctx context.Context, id, prefix string,
) (userID, poolID, appID string, state []byte, err error) {
	if !strings.HasPrefix(id, prefix) {
		return "", "", "", nil, fmt.Errorf("%w: unknown ceremony", ErrWebAuthnVerificationFailed)
	}
	if store, ok := s.ceremonies.(ScopedCeremonyStore); ok {
		userID, poolID, appID, state, ok, err = store.TakeCeremonyScoped(ctx, id)
		if err != nil {
			return "", "", "", nil, fmt.Errorf("auth: take webauthn ceremony: %w", err)
		}
		if !ok {
			return "", "", "", nil, fmt.Errorf("%w: ceremony expired or already used", ErrWebAuthnVerificationFailed)
		}

		return userID, poolID, appID, state, nil
	}
	userID, state, ok, err := s.ceremonies.TakeCeremony(ctx, id)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("auth: take webauthn ceremony: %w", err)
	}
	if !ok {
		return "", "", "", nil, fmt.Errorf("%w: ceremony expired or already used", ErrWebAuthnVerificationFailed)
	}

	return userID, "", "", state, nil
}

// saveCeremony stores a ceremony with its pool and application when the store
// supports it.
func (s *Service) saveCeremony(ctx context.Context, id, userID string, state []byte) error {
	if store, ok := s.ceremonies.(ScopedCeremonyStore); ok {
		if err := store.SaveCeremonyScoped(
			ctx, id, userID, scope.Pool(ctx), scope.ApplicationID(ctx), state, s.cfg.CeremonyTTL,
		); err != nil {
			return fmt.Errorf("auth: save scoped ceremony: %w", err)
		}

		return nil
	}
	if err := s.ceremonies.SaveCeremony(ctx, id, userID, state, s.cfg.CeremonyTTL); err != nil {
		return fmt.Errorf("auth: save ceremony: %w", err)
	}

	return nil
}

// FinishWebAuthnRegistrationFor is FinishWebAuthnRegistration that additionally
// requires the ceremony to belong to userID, the authenticated user making the
// request (never a value taken from the request body). A different user, or an
// empty userID, yields ErrCeremonyUserMismatch (joined with
// ErrWebAuthnVerificationFailed); the ceremony is consumed either way.
func (s *Service) FinishWebAuthnRegistrationFor(
	ctx context.Context,
	userID string,
	ceremony RegistrationCeremony,
	attestationResponse []byte,
) error {
	return s.finishWebAuthnRegistration(ctx, userID, ceremony, attestationResponse)
}

func (s *Service) finishWebAuthnRegistration(
	ctx context.Context,
	expectedUserID string,
	ceremony RegistrationCeremony,
	attestationResponse []byte,
) error {
	if err := s.checkCeremonyConfig(); err != nil {
		return err
	}
	if s.ceremonies != nil {
		userID, poolID, appID, state, err := s.takeCeremony(ctx, ceremony.ID, ceremonyIDPrefixRegister)
		if err != nil {
			return err
		}
		ceremony.UserID, ceremony.State = userID, state
		ceremony.PoolID, ceremony.AppID = poolID, appID
	} else if s.ceremonySigningActive() {
		if err := s.verifyCeremony(
			ctx, ceremonyKindRegister, ceremony.UserID, ceremony.State, ceremony.ExpiresAt, ceremony.Signature,
		); err != nil {
			return err
		}
	}
	if err := s.checkCeremonyScope(ctx, ceremony.PoolID, ceremony.AppID); err != nil {
		return err
	}
	if expectedUserID == "" || ceremony.UserID != expectedUserID {
		return errCeremonyUserMismatch()
	}
	if s.cfg.MaxCredentialsPerUser > 0 {
		existing, err := s.credentials.FindCredentialsByUserID(ctx, ceremony.UserID)
		if err != nil {
			return fmt.Errorf("auth: list credentials for registration: %w", err)
		}
		if s.atCredentialCap(len(existing)) {
			return ErrTooManyCredentials
		}
	}
	cred, err := s.finishRegistration(ctx, ceremony, attestationResponse)
	if err != nil {
		return fmt.Errorf("auth: finish webauthn registration: %w", err)
	}
	cred.UserID = ceremony.UserID
	if err := s.credentials.SaveCredential(ctx, cred); err != nil {
		return fmt.Errorf("auth: save webauthn credential: %w", err)
	}
	return nil
}

// ListWebAuthnCredentials implements Authenticator.
func (s *Service) ListWebAuthnCredentials(ctx context.Context, userID string) ([]Credential, error) {
	creds, err := s.credentials.FindCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list webauthn credentials: %w", err)
	}
	return creds, nil
}

// DeleteWebAuthnCredential implements Authenticator.
func (s *Service) DeleteWebAuthnCredential(ctx context.Context, userID, credentialID string) error {
	if err := s.credentials.DeleteCredential(ctx, userID, credentialID); err != nil {
		return fmt.Errorf("auth: delete webauthn credential: %w", err)
	}
	return nil
}

// BeginWebAuthnLogin implements Authenticator. To avoid account enumeration an
// unknown, disabled/unverified, or credential-less account all yield
// ErrInvalidCredentials.
func (s *Service) BeginWebAuthnLogin(ctx context.Context, email string) ([]byte, LoginCeremony, error) {
	if err := s.checkCeremonyConfig(); err != nil {
		return nil, LoginCeremony{}, err
	}
	s.warnWebAuthnWithoutCeremonies()
	identity, err := s.lookup.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, LoginCeremony{}, ErrInvalidCredentials
		}
		return nil, LoginCeremony{}, fmt.Errorf("auth: begin webauthn login: find email: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return nil, LoginCeremony{}, ErrInvalidCredentials
	}

	credentials, err := s.credentials.FindCredentialsByUserID(ctx, identity.ID)
	if err != nil {
		return nil, LoginCeremony{}, fmt.Errorf("auth: list credentials for login: %w", err)
	}
	if len(credentials) == 0 {
		return nil, LoginCeremony{}, ErrInvalidCredentials
	}

	options, ceremony, err := s.beginLogin(ctx, identity.ID, credentials)
	if err != nil {
		return nil, LoginCeremony{}, fmt.Errorf("auth: begin webauthn login: %w", err)
	}
	ceremony.PoolID, ceremony.AppID = scope.Pool(ctx), scope.ApplicationID(ctx)
	if s.ceremonies != nil {
		ceremony.ID = ceremonyIDPrefixLogin + generateToken(TokenLength)
		if err = s.saveCeremony(ctx, ceremony.ID, ceremony.UserID, ceremony.State); err != nil {
			return nil, LoginCeremony{}, fmt.Errorf("auth: save webauthn ceremony: %w", err)
		}
	} else if s.ceremonySigningActive() {
		ceremony.ExpiresAt = s.ceremonyExpiry()
		ceremony.Signature = s.signCeremony(ctx, ceremonyKindLogin, ceremony.UserID, ceremony.State, ceremony.ExpiresAt)
	}
	return options, ceremony, nil
}

// FinishWebAuthnLoginFor is FinishWebAuthnLogin that additionally requires the
// ceremony to belong to expectedUserID, rejecting a mismatch with
// ErrCeremonyUserMismatch (joined with ErrWebAuthnVerificationFailed).
//
// expectedUserID is whatever the caller already knows about who is logging in
// (for example the account resolved from the pre-auth step). It MAY be empty
// for discoverable/usernameless flows where the user is only learned from the
// ceremony; an empty value skips the comparison, exactly like
// FinishWebAuthnLogin. The ceremony is consumed either way.
func (s *Service) FinishWebAuthnLoginFor(
	ctx context.Context,
	expectedUserID string,
	ceremony LoginCeremony,
	assertionResponse []byte,
	device DeviceInfo,
) (Result, error) {
	return s.finishWebAuthnLogin(ctx, expectedUserID, ceremony, assertionResponse, device)
}

func (s *Service) finishWebAuthnLogin(
	ctx context.Context,
	expectedUserID string,
	ceremony LoginCeremony,
	assertionResponse []byte,
	device DeviceInfo,
) (Result, error) {
	if err := s.checkCeremonyConfig(); err != nil {
		return Result{}, err
	}
	if s.ceremonies != nil {
		userID, poolID, appID, state, err := s.takeCeremony(ctx, ceremony.ID, ceremonyIDPrefixLogin)
		if err != nil {
			return Result{}, err
		}
		ceremony.UserID, ceremony.State = userID, state
		ceremony.PoolID, ceremony.AppID = poolID, appID
	} else if s.ceremonySigningActive() {
		if err := s.verifyCeremony(
			ctx, ceremonyKindLogin, ceremony.UserID, ceremony.State, ceremony.ExpiresAt, ceremony.Signature,
		); err != nil {
			return Result{}, err
		}
	}
	if err := s.checkCeremonyScope(ctx, ceremony.PoolID, ceremony.AppID); err != nil {
		return Result{}, err
	}
	if expectedUserID != "" && ceremony.UserID != expectedUserID {
		return Result{}, errCeremonyUserMismatch()
	}

	identity, err := s.lookup.FindByID(ctx, ceremony.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Result{}, ErrWebAuthnVerificationFailed
		}
		return Result{}, fmt.Errorf("auth: finish webauthn login: find user: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return Result{}, ErrUserInactive
	}

	credentials, err := s.credentials.FindCredentialsByUserID(ctx, ceremony.UserID)
	if err != nil {
		return Result{}, fmt.Errorf("auth: list credentials for login: %w", err)
	}

	credentialID, newSignCount, userVerified, err := s.verifyLogin(ctx, ceremony, credentials, assertionResponse)
	if err != nil {
		return Result{}, fmt.Errorf("auth: finish webauthn login: %w", err)
	}
	if err = s.credentials.UpdateCredentialSignCount(ctx, credentialID, newSignCount); err != nil {
		return Result{}, fmt.Errorf("auth: update credential sign count: %w", err)
	}

	// A touch alone proves possession of the authenticator, one factor: a user
	// with TOTP still owes it.
	if identity.TOTPEnabled && !userVerified {
		preAuthToken, issueErr := s.issuePreAuth(ctx, identity.ID)
		if issueErr != nil {
			return Result{}, fmt.Errorf("auth: finish webauthn login: %w", issueErr)
		}

		return Result{PreAuthToken: preAuthToken, NeedsTwoFA: true, User: userInfoFrom(identity)}, nil
	}

	pair, err := s.IssueTokenPair(ctx, ceremony.UserID, device)
	if err != nil {
		return Result{}, fmt.Errorf("auth: finish webauthn login: issue token pair: %w", err)
	}
	return Result{Pair: &pair, User: userInfoFrom(identity)}, nil
}

// BeginDiscoverableWebAuthnLogin implements DiscoverableWebAuthnAuthenticator.
// It returns ErrUnsupported when the configured WebAuthnPort cannot do
// discoverable logins.
func (s *Service) BeginDiscoverableWebAuthnLogin(ctx context.Context) ([]byte, LoginCeremony, error) {
	port, ok := s.webauthn.(DiscoverableLoginPort)
	if !ok {
		return nil, LoginCeremony{}, ErrUnsupported
	}
	if err := s.checkCeremonyConfig(); err != nil {
		return nil, LoginCeremony{}, err
	}
	s.warnWebAuthnWithoutCeremonies()

	options, ceremony, err := port.BeginDiscoverableLogin()
	if err != nil {
		return nil, LoginCeremony{}, fmt.Errorf("auth: begin discoverable webauthn login: %w", err)
	}
	ceremony.PoolID, ceremony.AppID = scope.Pool(ctx), scope.ApplicationID(ctx)
	if s.ceremonies != nil {
		ceremony.ID = ceremonyIDPrefixLogin + generateToken(TokenLength)
		if err = s.saveCeremony(ctx, ceremony.ID, "", ceremony.State); err != nil {
			return nil, LoginCeremony{}, fmt.Errorf("auth: save webauthn ceremony: %w", err)
		}
	} else if s.ceremonySigningActive() {
		ceremony.ExpiresAt = s.ceremonyExpiry()
		ceremony.Signature = s.signCeremony(ctx, ceremonyKindLogin, "", ceremony.State, ceremony.ExpiresAt)
	}

	return options, ceremony, nil
}

// FinishDiscoverableWebAuthnLogin implements DiscoverableWebAuthnAuthenticator.
// The ceremony is consumed whatever the outcome. An unknown credential, a user
// handle that names nobody and a bad signature are all
// ErrWebAuthnVerificationFailed; an account that cannot sign in is told
// ErrUserInactive only after the assertion has been verified.
func (s *Service) FinishDiscoverableWebAuthnLogin(
	ctx context.Context,
	ceremony LoginCeremony,
	assertionResponse []byte,
	device DeviceInfo,
) (Result, error) {
	port, ok := s.webauthn.(DiscoverableLoginPort)
	if !ok {
		return Result{}, ErrUnsupported
	}
	if err := s.checkCeremonyConfig(); err != nil {
		return Result{}, err
	}
	if err := s.checkCeremonyScope(ctx, ceremony.PoolID, ceremony.AppID); err != nil {
		return Result{}, err
	}
	if err := s.openDiscoverableCeremony(ctx, &ceremony); err != nil {
		return Result{}, err
	}

	var identity UserIdentity
	resolve := func(handle []byte) (string, []Credential, error) {
		found, err := s.lookup.FindByID(ctx, string(handle))
		if err != nil {
			return "", nil, fmt.Errorf("find user for handle: %w", err)
		}
		identity = found
		credentials, err := s.credentials.FindCredentialsByUserID(ctx, found.ID)
		if err != nil {
			return "", nil, fmt.Errorf("list credentials: %w", err)
		}

		return found.ID, credentials, nil
	}
	userID, credentialID, newSignCount, err := port.FinishDiscoverableLogin(ceremony, assertionResponse, resolve)
	if err != nil {
		return Result{}, fmt.Errorf("auth: finish discoverable webauthn login: %w", err)
	}
	if identity.ID != userID {
		return Result{}, ErrWebAuthnVerificationFailed
	}
	if identity.Disabled || !identity.Verified {
		return Result{}, ErrUserInactive
	}
	if err = s.credentials.UpdateCredentialSignCount(ctx, credentialID, newSignCount); err != nil {
		return Result{}, fmt.Errorf("auth: update credential sign count: %w", err)
	}
	pair, err := s.IssueTokenPair(ctx, userID, device)
	if err != nil {
		return Result{}, fmt.Errorf("auth: finish discoverable webauthn login: issue token pair: %w", err)
	}

	return Result{Pair: &pair, User: userInfoFrom(identity)}, nil
}

// openDiscoverableCeremony takes the ceremony from the store, or verifies its
// signature, and requires it to have been begun with no user.
func (s *Service) openDiscoverableCeremony(ctx context.Context, ceremony *LoginCeremony) error {
	if s.ceremonies != nil {
		userID, poolID, appID, state, err := s.takeCeremony(ctx, ceremony.ID, ceremonyIDPrefixLogin)
		if err != nil {
			return err
		}
		ceremony.UserID, ceremony.State = userID, state
		ceremony.PoolID, ceremony.AppID = poolID, appID
	} else if s.ceremonySigningActive() {
		if err := s.verifyCeremony(
			ctx, ceremonyKindLogin, ceremony.UserID, ceremony.State, ceremony.ExpiresAt, ceremony.Signature,
		); err != nil {
			return err
		}
	}
	if err := s.checkCeremonyScope(ctx, ceremony.PoolID, ceremony.AppID); err != nil {
		return err
	}
	// A ceremony begun for a known user is not a discoverable one; letting it
	// finish here would skip the credential list that user's login was limited to.
	if ceremony.UserID != "" {
		return fmt.Errorf("%w: the ceremony names a user", ErrWebAuthnVerificationFailed)
	}

	return nil
}

// checkCeremonyScope refuses a ceremony begun in another pool or application.
func (s *Service) checkCeremonyScope(ctx context.Context, poolID, appID string) error {
	if poolID == "" {
		return nil
	}
	if poolID != scope.Pool(ctx) || (appID != "" && appID != scope.ApplicationID(ctx)) {
		return fmt.Errorf("%w: %w", ErrApplicationMismatch, ErrWebAuthnVerificationFailed)
	}

	return nil
}
