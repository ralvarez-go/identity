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

	// ExpiresAt and Signature are set by BeginWebAuthnRegistration only when
	// Config.CeremonySigningKey is configured and no CeremonyStore is. The
	// signature (HMAC-SHA256 over kind, UserID, State and ExpiresAt) must be
	// passed back unchanged to FinishWebAuthnRegistration[For].
	ExpiresAt time.Time
	// ID identifies the ceremony in a CeremonyStore. It is set by
	// BeginWebAuthnRegistration only when a CeremonyStore is configured and
	// must be passed back unchanged to FinishWebAuthnRegistration.
	ID     string
	UserID string
	// PoolID and AppID bind the ceremony to the tenant that began it.
	PoolID string
	AppID  string
	State  []byte

	Signature []byte
}

// LoginCeremony holds the state for a WebAuthn login ceremony, persisted
// between BeginWebAuthnLogin and FinishWebAuthnLogin.
type LoginCeremony struct {

	// ExpiresAt and Signature: see RegistrationCeremony.
	ExpiresAt time.Time
	// ID identifies the ceremony in a CeremonyStore (see RegistrationCeremony.ID).
	ID     string
	UserID string
	// PoolID and AppID bind the ceremony to the tenant that began it.
	PoolID string
	AppID  string
	State  []byte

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

// VerifiedLoginPort is an OPTIONAL capability of a WebAuthnPort: finishing a
// login and saying whether the authenticator verified the user (PIN or
// biometric). Without it every email-first assertion counts as unverified, so a
// user with TOTP is asked for it. auth/webauthn implements it.
type VerifiedLoginPort interface {
	// FinishLoginVerified is WebAuthnLoginCeremony.FinishLogin also reporting the
	// user-verification flag of the verified assertion.
	FinishLoginVerified(
		ctx context.Context, ceremony LoginCeremony, credentials []Credential, assertionResponse []byte,
	) (credentialID string, newSignCount uint32, userVerified bool, err error)
}

// UserHandleResolver finds, for the user handle an authenticator returned in a
// discoverable (usernameless) assertion, the user it names and that user's
// credentials. The handle is the WebAuthn user id the credential was registered
// with, which identity sets to the user's id. It reports a handle that names no
// user as an error, and must not reveal whether an account is inactive: the
// check runs after the signature is verified.
type UserHandleResolver func(userHandle []byte) (userID string, credentials []Credential, err error)

// DiscoverableLoginPort is an OPTIONAL capability of a WebAuthnPort: sign-in
// with a passkey the user picks without typing an email first. auth/webauthn
// implements it. The credentials must have been registered as discoverable (the
// adapter's ResidentKey setting), or an authenticator will not offer them.
type DiscoverableLoginPort interface {
	// BeginDiscoverableLogin starts a login with no user: the assertion options
	// carry no allowed credentials, and the ceremony has an empty UserID. User
	// verification is always required, because without a username the passkey
	// is the only factor and possession alone must not be enough.
	BeginDiscoverableLogin() (options []byte, ceremony LoginCeremony, err error)

	// FinishDiscoverableLogin verifies assertionResponse against ceremony,
	// asking resolve who the user handle names. It returns that user's id, the
	// matched credential's id and its new signature counter, or
	// ErrWebAuthnVerificationFailed.
	FinishDiscoverableLogin(
		ceremony LoginCeremony,
		assertionResponse []byte,
		resolve UserHandleResolver,
	) (userID, credentialID string, newSignCount uint32, err error)
}

// DiscoverableWebAuthnAuthenticator is an OPTIONAL capability of an
// Authenticator, implemented by *Service when its WebAuthnPort is a
// DiscoverableLoginPort. Callers type-assert, as for the other capabilities.
type DiscoverableWebAuthnAuthenticator interface {
	// BeginDiscoverableWebAuthnLogin starts a passkey login with no email. The
	// ceremony is kept and protected exactly as BeginWebAuthnLogin's.
	BeginDiscoverableWebAuthnLogin(ctx context.Context) (options []byte, ceremony LoginCeremony, err error)

	// FinishDiscoverableWebAuthnLogin verifies the assertion, learns the user from
	// it, and issues a TokenPair like FinishWebAuthnLogin. A passkey is a complete
	// proof (with user verification), so a second factor is not asked for.
	FinishDiscoverableWebAuthnLogin(
		ctx context.Context,
		ceremony LoginCeremony,
		assertionResponse []byte,
		device DeviceInfo,
	) (Result, error)
}
