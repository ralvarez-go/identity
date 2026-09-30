package auth

import (
	"context"
	"time"
)

// Credential is one registered WebAuthn authenticator (a Face ID/Touch ID/
// Windows Hello enrollment, or a hardware key) bound to a user. ID is the
// credential ID assigned by the authenticator (base64url-encoded), globally
// unique per the FIDO2 spec — it is used directly as the store's lookup key,
// no separate surrogate key is needed.
type Credential struct {
	CreatedAt       time.Time
	ID              string
	UserID          string
	AttestationType string
	PublicKey       []byte
	Transports      []string
	SignCount       uint32
}

// RegistrationCeremony and LoginCeremony carry the state that must survive
// between the "begin" and "finish" round trips of a WebAuthn ceremony. State
// is an opaque blob the WebAuthnPort adapter defines and round-trips — ports
// and callers never inspect it, only persist and return it unchanged (e.g. in
// a session or short-lived cache) between the two calls.
type RegistrationCeremony struct {
	// ID identifies the ceremony in a CeremonyStore. It is set by
	// BeginWebAuthnRegistration only when a CeremonyStore is configured and
	// must be passed back unchanged to FinishWebAuthnRegistration.
	ID     string
	UserID string
	State  []byte

	// ExpiresAt and Signature are set by BeginWebAuthnRegistration only when
	// Config.CeremonySigningKey is configured and no CeremonyStore is. The
	// signature (HMAC-SHA256 over kind, UserID, State and ExpiresAt) must be
	// passed back unchanged to FinishWebAuthnRegistration[For].
	ExpiresAt time.Time
	Signature []byte
}

// LoginCeremony holds the state for a WebAuthn login ceremony, persisted
// between BeginWebAuthnLogin and FinishWebAuthnLogin.
type LoginCeremony struct {
	// ID identifies the ceremony in a CeremonyStore (see RegistrationCeremony.ID).
	ID     string
	UserID string
	State  []byte

	// ExpiresAt and Signature: see RegistrationCeremony.
	ExpiresAt time.Time
	Signature []byte
}

// CredentialWriter persists, updates, and removes WebAuthn credentials.
type CredentialWriter interface {
	// SaveCredential persists a newly registered credential.
	SaveCredential(ctx context.Context, c Credential) error

	// UpdateCredentialSignCount persists the authenticator's new signature
	// counter after a successful login, used to detect cloned authenticators.
	UpdateCredentialSignCount(ctx context.Context, credentialID string, count uint32) error

	// DeleteCredential removes one credential. Scoped to userID so a caller
	// can never delete another user's credential by guessing its ID.
	DeleteCredential(ctx context.Context, userID, credentialID string) error
}

// CredentialReader retrieves registered WebAuthn credentials.
type CredentialReader interface {
	// FindCredentialsByUserID returns every credential registered for userID,
	// used both to populate WebAuthnPort ceremonies and for account management
	// (listing enrolled authenticators).
	FindCredentialsByUserID(ctx context.Context, userID string) ([]Credential, error)
}

// CredentialStore persists registered WebAuthn credentials. Postgres-backed,
// same as AccessTokenStore/RefreshTokenStore.
type CredentialStore interface {
	CredentialWriter
	CredentialReader
}

// WebAuthnRegistrationCeremony performs the enrollment half of the FIDO2
// ceremony cryptography.
type WebAuthnRegistrationCeremony interface {
	// BeginRegistration starts an enrollment ceremony for userID. existing is
	// passed so the adapter can exclude already-registered authenticators.
	// options is the opaque JSON payload the caller returns verbatim to the
	// frontend for navigator.credentials.create().
	BeginRegistration(
		userID, userName, userDisplayName string,
		existing []Credential,
	) (options []byte, ceremony RegistrationCeremony, err error)

	// FinishRegistration verifies attestationResponse (the raw JSON body from
	// navigator.credentials.create()) against ceremony. Returns
	// ErrWebAuthnVerificationFailed on any verification failure.
	FinishRegistration(ceremony RegistrationCeremony, attestationResponse []byte) (Credential, error)
}

// WebAuthnLoginCeremony performs the login half of the FIDO2 ceremony
// cryptography.
type WebAuthnLoginCeremony interface {
	// BeginLogin starts a login ceremony for a user identified by userID,
	// scoped to their registered credentials. options is the opaque JSON
	// payload the caller returns verbatim to the frontend for
	// navigator.credentials.get().
	BeginLogin(userID string, credentials []Credential) (options []byte, ceremony LoginCeremony, err error)

	// FinishLogin verifies assertionResponse (the raw JSON body from
	// navigator.credentials.get()) against ceremony and credentials. Returns
	// the matched credential's ID and its new signature counter on success,
	// or ErrWebAuthnVerificationFailed on any verification failure.
	FinishLogin(
		ceremony LoginCeremony,
		credentials []Credential,
		assertionResponse []byte,
	) (credentialID string, newSignCount uint32, err error)
}

// WebAuthnPort performs the FIDO2 ceremony cryptography (challenge
// generation, attestation/assertion verification). The mechanism — which
// library, which relying-party config — is entirely an adapter concern, same
// pattern as TokenIssuer and TOTPPort.
type WebAuthnPort interface {
	WebAuthnRegistrationCeremony
	WebAuthnLoginCeremony
}
