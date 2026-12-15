// Package webauthn implements auth.WebAuthnPort using
// github.com/go-webauthn/webauthn.
package webauthn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"go.ralva.dev/identity/v3/auth"
)

const (
	// ResidentKeyPreferred asks for a discoverable credential when the
	// authenticator can make one.
	ResidentKeyPreferred ResidentKeyRequirement = "preferred"
	// ResidentKeyRequired fails registration on an authenticator that cannot.
	ResidentKeyRequired ResidentKeyRequirement = "required"
)

// ErrConfig is returned, wrapped, by New for a setting it does not accept.
var ErrConfig = errors.New("webauthn: invalid config")

var (
	_ auth.WebAuthnPort          = (*Adapter)(nil)
	_ auth.DiscoverableLoginPort = (*Adapter)(nil)
)

// Config is the relying-party configuration, supplied by the consuming app
// (it owns Viper/env config; identity only accepts plain values — same
// pattern as auth/jwt.NewIssuer taking a secret string, not a config file).
//
// Ceremony security: the ceremony state returned by Begin* is an opaque blob
// the CALLER holds until Finish*. Without an auth.CeremonyStore on the auth
// Service that blob is unsigned and replayable until it expires (this adapter
// enforces the library's default timeouts server-side), and the client can
// downgrade UserVerification by tampering with it. Configure a CeremonyStore
// in production.
//
// Local dev note: localhost is treated as a secure context by browsers, so
// RPID: "localhost" works without TLS.
type Config struct {
	RPID          string
	RPDisplayName string

	// ResidentKey asks authenticators to create discoverable credentials
	// (passkeys) at registration, which sign-in with no email needs. Use
	// ResidentKeyPreferred to get them where the authenticator can make them, or
	// ResidentKeyRequired to refuse an authenticator that cannot. Empty keeps the
	// library default, which does not ask for one. Credentials registered before
	// it was set may not be discoverable.
	ResidentKey ResidentKeyRequirement
	RPOrigins   []string

	// RequireUserVerification makes login ceremonies demand user verification
	// (PIN/biometric) from the authenticator, which is what makes a passkey
	// login a true multi-factor proof. False keeps the library default
	// ("preferred").
	RequireUserVerification bool

	// OfferMLDSA lists the ML-DSA-44, ML-DSA-65 and ML-DSA-87 credential
	// algorithms ahead of EdDSA, ES256 and RS256 at registration, so an
	// authenticator that supports a post-quantum scheme creates a post-quantum
	// passkey while classical authenticators still enroll. False keeps the
	// library default list.
	OfferMLDSA bool
}

// ResidentKeyRequirement is how strongly registration asks for a discoverable
// credential.
type ResidentKeyRequirement string

// Adapter implements auth.WebAuthnPort and auth.DiscoverableLoginPort.
type Adapter struct {
	wan         *webauthn.WebAuthn
	residentKey ResidentKeyRequirement
	requireUV   bool
	offerMLDSA  bool
}

// ceremonyUser adapts a plain userID/credential set to webauthn.User for the
// duration of a single ceremony. It is never persisted.
type ceremonyUser struct {
	id          string
	name        string
	displayName string
	credentials []webauthn.Credential
}

// New constructs an Adapter from cfg.
func New(cfg Config) (*Adapter, error) {
	wan, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.RPOrigins,
		// Enforce ceremony expiry server-side: the expiry is stamped into the
		// ceremony state, so ceremonies lapse even without a CeremonyStore.
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true},
			Registration: webauthn.TimeoutConfig{Enforce: true},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: configure relying party: %w", err)
	}
	switch cfg.ResidentKey {
	case "", ResidentKeyPreferred, ResidentKeyRequired:
	default:
		return nil, fmt.Errorf("%w: ResidentKey %q", ErrConfig, cfg.ResidentKey)
	}
	return &Adapter{
		wan:         wan,
		requireUV:   cfg.RequireUserVerification,
		residentKey: cfg.ResidentKey,
		offerMLDSA:  cfg.OfferMLDSA,
	}, nil
}

// BeginRegistration implements auth.WebAuthnPort.
func (a *Adapter) BeginRegistration(
	userID, userName, userDisplayName string,
	existing []auth.Credential,
) ([]byte, auth.RegistrationCeremony, error) {
	libCreds, err := toLibraryCredentials(existing)
	if err != nil {
		return nil, auth.RegistrationCeremony{}, err
	}
	u := ceremonyUser{
		id:          userID,
		name:        userName,
		displayName: userDisplayName,
		credentials: libCreds,
	}

	exclusions := make([]protocol.CredentialDescriptor, len(u.credentials))
	for i, c := range u.credentials {
		exclusions[i] = c.Descriptor()
	}

	opts := []webauthn.RegistrationOption{webauthn.WithExclusions(exclusions)}
	if a.residentKey != "" {
		opts = append(opts, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirement(a.residentKey)))
	}
	if a.offerMLDSA {
		opts = append(opts, webauthn.WithCredentialParameters(webauthn.CredentialParametersPQCRecommendedL3()))
	}
	creation, session, err := a.wan.BeginRegistration(u, opts...)
	if err != nil {
		return nil, auth.RegistrationCeremony{}, fmt.Errorf("webauthn: begin registration: %w", err)
	}

	options, ceremony, err := marshalCeremony(userID, creation, session)
	if err != nil {
		return nil, auth.RegistrationCeremony{}, err
	}
	return options, auth.RegistrationCeremony{UserID: userID, State: ceremony}, nil
}

// FinishRegistration implements auth.WebAuthnPort.
func (a *Adapter) FinishRegistration(
	ceremony auth.RegistrationCeremony,
	attestationResponse []byte,
) (auth.Credential, error) {
	var session webauthn.SessionData
	if err := json.Unmarshal(ceremony.State, &session); err != nil {
		return auth.Credential{}, fmt.Errorf("%w: decode ceremony state: %w", auth.ErrWebAuthnVerificationFailed, err)
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(attestationResponse)
	if err != nil {
		return auth.Credential{}, fmt.Errorf("%w: parse attestation: %w", auth.ErrWebAuthnVerificationFailed, err)
	}

	cred, err := a.wan.CreateCredential(ceremonyUser{id: ceremony.UserID}, session, parsed)
	if err != nil {
		return auth.Credential{}, fmt.Errorf("%w: %w", auth.ErrWebAuthnVerificationFailed, err)
	}

	return fromLibraryCredential(ceremony.UserID, cred), nil
}

// BeginLogin implements auth.WebAuthnPort.
func (a *Adapter) BeginLogin(userID string, credentials []auth.Credential) ([]byte, auth.LoginCeremony, error) {
	libCreds, err := toLibraryCredentials(credentials)
	if err != nil {
		return nil, auth.LoginCeremony{}, err
	}
	u := ceremonyUser{id: userID, credentials: libCreds}

	var opts []webauthn.LoginOption
	if a.requireUV {
		opts = append(opts, webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	assertion, session, err := a.wan.BeginLogin(u, opts...)
	if err != nil {
		return nil, auth.LoginCeremony{}, fmt.Errorf("webauthn: begin login: %w", err)
	}

	options, ceremony, err := marshalCeremony(userID, assertion, session)
	if err != nil {
		return nil, auth.LoginCeremony{}, err
	}
	return options, auth.LoginCeremony{UserID: userID, State: ceremony}, nil
}

// FinishLogin implements auth.WebAuthnPort.
func (a *Adapter) FinishLogin(
	ceremony auth.LoginCeremony,
	credentials []auth.Credential,
	assertionResponse []byte,
) (credentialID string, newSignCount uint32, err error) {
	credentialID, newSignCount, _, err = a.finishLogin(ceremony, credentials, assertionResponse)

	return credentialID, newSignCount, err
}

// FinishLoginVerified implements auth.VerifiedLoginPort.
func (a *Adapter) FinishLoginVerified(
	_ context.Context,
	ceremony auth.LoginCeremony,
	credentials []auth.Credential,
	assertionResponse []byte,
) (credentialID string, newSignCount uint32, userVerified bool, err error) {
	return a.finishLogin(ceremony, credentials, assertionResponse)
}

// finishLogin validates the assertion. userVerified is read from the
// authenticator data the signature covers.
func (a *Adapter) finishLogin(
	ceremony auth.LoginCeremony,
	credentials []auth.Credential,
	assertionResponse []byte,
) (credentialID string, newSignCount uint32, userVerified bool, err error) {
	var session webauthn.SessionData
	if err = json.Unmarshal(ceremony.State, &session); err != nil {
		return "", 0, false, fmt.Errorf("%w: decode ceremony state: %w", auth.ErrWebAuthnVerificationFailed, err)
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionResponse)
	if err != nil {
		return "", 0, false, fmt.Errorf("%w: parse assertion: %w", auth.ErrWebAuthnVerificationFailed, err)
	}

	libCreds, err := toLibraryCredentials(credentials)
	if err != nil {
		return "", 0, false, fmt.Errorf("%w: %w", auth.ErrWebAuthnVerificationFailed, err)
	}
	u := ceremonyUser{id: ceremony.UserID, credentials: libCreds}
	cred, err := a.wan.ValidateLogin(u, session, parsed)
	if err != nil {
		return "", 0, false, fmt.Errorf("%w: %w", auth.ErrWebAuthnVerificationFailed, err)
	}
	if cred.Authenticator.CloneWarning {
		return "", 0, false, fmt.Errorf("%w: %w", auth.ErrWebAuthnVerificationFailed, auth.ErrWebAuthnCloneDetected)
	}

	return encodeCredentialID(cred.ID), cred.Authenticator.SignCount,
		parsed.Response.AuthenticatorData.Flags.HasUserVerified(), nil
}

// BeginDiscoverableLogin implements auth.DiscoverableLoginPort. User
// verification is required whatever RequireUserVerification says: with no
// username, the passkey is the whole proof.
func (a *Adapter) BeginDiscoverableLogin() ([]byte, auth.LoginCeremony, error) {
	assertion, session, err := a.wan.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, auth.LoginCeremony{}, fmt.Errorf("webauthn: begin discoverable login: %w", err)
	}
	options, state, err := marshalCeremony("", assertion, session)
	if err != nil {
		return nil, auth.LoginCeremony{}, err
	}

	return options, auth.LoginCeremony{State: state}, nil
}

// FinishDiscoverableLogin implements auth.DiscoverableLoginPort. The library
// checks that the user handle in the assertion is the one resolve returns the
// user for, and that the credential belongs to that user.
func (a *Adapter) FinishDiscoverableLogin(
	ceremony auth.LoginCeremony,
	assertionResponse []byte,
	resolve auth.UserHandleResolver,
) (userID, credentialID string, newSignCount uint32, err error) {
	var session webauthn.SessionData
	if err = json.Unmarshal(ceremony.State, &session); err != nil {
		return "", "", 0, fmt.Errorf("%w: decode ceremony state: %w", auth.ErrWebAuthnVerificationFailed, err)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionResponse)
	if err != nil {
		return "", "", 0, fmt.Errorf("%w: parse assertion: %w", auth.ErrWebAuthnVerificationFailed, err)
	}

	handler := func(_, userHandle []byte) (webauthn.User, error) {
		id, credentials, resolveErr := resolve(userHandle)
		if resolveErr != nil {
			return nil, resolveErr
		}
		libCreds, convErr := toLibraryCredentials(credentials)
		if convErr != nil {
			return nil, convErr
		}

		return ceremonyUser{id: id, credentials: libCreds}, nil
	}
	user, cred, err := a.wan.ValidatePasskeyLogin(handler, session, parsed)
	if err != nil {
		return "", "", 0, fmt.Errorf("%w: %w", auth.ErrWebAuthnVerificationFailed, err)
	}
	if cred.Authenticator.CloneWarning {
		return "", "", 0, fmt.Errorf("%w: %w", auth.ErrWebAuthnVerificationFailed, auth.ErrWebAuthnCloneDetected)
	}

	return string(user.WebAuthnID()), encodeCredentialID(cred.ID), cred.Authenticator.SignCount, nil
}

// WebAuthnID implements webauthn.User.
func (u ceremonyUser) WebAuthnID() []byte {
	return []byte(u.id)
}

// WebAuthnName implements webauthn.User.
func (u ceremonyUser) WebAuthnName() string {
	return u.name
}

// WebAuthnDisplayName implements webauthn.User.
func (u ceremonyUser) WebAuthnDisplayName() string {
	return u.displayName
}

// WebAuthnCredentials implements webauthn.User.
func (u ceremonyUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

// marshalCeremony JSON-encodes the client-facing options and the
// library's SessionData (the opaque ceremony state).
func marshalCeremony(
	userID string,
	options any,
	session *webauthn.SessionData,
) (optionsJSON, stateJSON []byte, err error) {
	optionsJSON, err = json.Marshal(options)
	if err != nil {
		return nil, nil, fmt.Errorf("webauthn: marshal options for user %s: %w", userID, err)
	}
	stateJSON, err = json.Marshal(session)
	if err != nil {
		return nil, nil, fmt.Errorf("webauthn: marshal ceremony state for user %s: %w", userID, err)
	}
	return optionsJSON, stateJSON, nil
}

// toLibraryCredentials reconstructs the library's Credential type from
// stored domain credentials, including the current SignCount, so
// ValidateLogin can verify the signature and detect a cloned authenticator.
// It fails on a stored credential ID that is not valid base64url.
func toLibraryCredentials(creds []auth.Credential) ([]webauthn.Credential, error) {
	out := make([]webauthn.Credential, len(creds))
	for i, c := range creds {
		id, err := decodeCredentialID(c.ID)
		if err != nil {
			return nil, err
		}
		transports := make([]protocol.AuthenticatorTransport, len(c.Transports))
		for j, t := range c.Transports {
			transports[j] = protocol.AuthenticatorTransport(t)
		}
		out[i] = webauthn.Credential{
			ID:              id,
			PublicKey:       c.PublicKey,
			AttestationType: c.AttestationType,
			Transport:       transports,
			Authenticator:   webauthn.Authenticator{SignCount: c.SignCount},
		}
	}
	return out, nil
}

// fromLibraryCredential projects a freshly created library Credential to the
// domain type for persistence via auth.CredentialStore.
func fromLibraryCredential(userID string, cred *webauthn.Credential) auth.Credential {
	transports := make([]string, len(cred.Transport))
	for i, t := range cred.Transport {
		transports[i] = string(t)
	}
	return auth.Credential{
		ID:              encodeCredentialID(cred.ID),
		UserID:          userID,
		AttestationType: cred.AttestationType,
		PublicKey:       cred.PublicKey,
		Transports:      transports,
		SignCount:       cred.Authenticator.SignCount,
	}
}

func encodeCredentialID(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}

func decodeCredentialID(id string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return nil, fmt.Errorf("webauthn: decode credential id %q: %w", id, err)
	}
	return decoded, nil
}
