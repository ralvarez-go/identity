package auth

import "errors"

// Sentinel errors — wrap one of these in an HTTP handler (or a gRPC
// interceptor) to map it to a status code, and check them with errors.Is. They
// live here, not next to the interfaces, so a caller finds them without reading
// the port file.
var (
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	ErrTokenExpired       = errors.New("auth: token expired")
	ErrTokenRevoked       = errors.New("auth: token revoked")
	ErrTokenInvalid       = errors.New("auth: token invalid")
	ErrTokenUsed          = errors.New("auth: token already used")
	// ErrTokenReuse signals that a refresh token was presented after already
	// being rotated — a strong signal of token theft. On receipt, the caller
	// must revoke every token in the user's rotation lineage.
	ErrTokenReuse = errors.New("auth: refresh token reuse detected")
	// ErrTokenRotated is returned instead of ErrTokenReuse when Config.RefreshReuseGrace
	// is set and a refresh token that was just rotated is presented again within
	// the grace window: the usual cause is two tabs refreshing at once, not theft.
	// Nothing is revoked; the caller should retry with the refresh token its
	// cookie now holds, which the winning request set.
	ErrTokenRotated = errors.New("auth: refresh token was just rotated")
	ErrLockedOut    = errors.New("auth: too many failed attempts")
	// ErrChallengeRequired is returned by Authenticate (and
	// AuthenticateWithChallenge) when an address has spent its unproven login
	// budget (Config.StepUpAfter wrong passwords across client IPs) and the
	// request carried no acceptable proof. It is not a credential failure: ask
	// the client for a fresh proof (a CAPTCHA response token, say) and retry.
	// A rejected proof is wrapped with it, and nothing was verified or counted.
	ErrChallengeRequired = errors.New("auth: step-up challenge required")
	// ErrChallengeConfig is returned by Service.Validate for a step-up setting
	// that cannot work: a negative Config.StepUpAfter, or a positive one with
	// no ChallengeVerifier wired through WithExtensions.
	ErrChallengeConfig = errors.New("auth: invalid step-up challenge configuration")
	ErrUserInactive    = errors.New("auth: account inactive or unverified")
	// ErrUnavailable signals that a backing store or dependency could not be
	// reached, so a verifier answers retry (5xx), never a credential failure
	// (401).
	ErrUnavailable         = errors.New("auth: unavailable")
	ErrNotFound            = errors.New("auth: not found")
	ErrEmailTaken          = errors.New("auth: email already taken")
	ErrRoleNotFound        = errors.New("auth: role not found")
	ErrRoleCodeTaken       = errors.New("auth: role code already taken")
	ErrPermissionNotFound  = errors.New("auth: permission not found")
	ErrPermissionCodeTaken = errors.New("auth: permission code already taken")
	// ErrAccountNotFound is returned when no linked provider account matches
	// the lookup, or when DeleteAccount targets an account the caller does not
	// own.
	ErrAccountNotFound = errors.New("auth: account not found")
	// ErrAccountAlreadyLinked is returned when a provider subject is already
	// linked to a user in the pool.
	ErrAccountAlreadyLinked = errors.New("auth: provider account already linked")
	// ErrLastSignInMethod is returned when removing a passkey or unlinking an
	// account would leave the user with no way to sign in.
	ErrLastSignInMethod   = errors.New("auth: that is the user's last sign-in method")
	ErrTOTPInvalid        = errors.New("auth: invalid TOTP or backup code")
	ErrTOTPAlreadyEnabled = errors.New("auth: TOTP already enabled")
	ErrTOTPNotEnabled     = errors.New("auth: TOTP not enabled")
	ErrBackupCodeInvalid  = errors.New("auth: backup code invalid or already used")
	ErrCredentialNotFound = errors.New("auth: webauthn credential not found")
	// ErrWebAuthnVerificationFailed covers every way a WebAuthn ceremony can
	// fail to verify: expired or mismatched ceremony state, and invalid
	// attestation/assertion signatures. Callers map it to a single 400/401 —
	// the FIDO2-level distinction is not actionable for the end user.
	ErrWebAuthnVerificationFailed = errors.New("auth: webauthn ceremony verification failed")

	// ErrWebAuthnCloneDetected is joined with ErrWebAuthnVerificationFailed
	// when the authenticator reports a sign-count regression (clone warning).
	ErrWebAuthnCloneDetected = errors.New("auth: webauthn authenticator may be cloned")

	// ErrTooManyCredentials is returned when registering another WebAuthn
	// credential would exceed Config.MaxCredentialsPerUser.
	ErrTooManyCredentials = errors.New("auth: too many webauthn credentials")

	// ErrPasswordTooLong is returned when a password exceeds MaxPasswordBytes
	// (the bcrypt input limit) instead of surfacing a hasher failure.
	ErrPasswordTooLong = errors.New("auth: password too long")

	// ErrShortPassword is the matchable sentinel wrapped by ErrPasswordTooShort
	// so callers and identity.Classify can detect minimum-length violations.
	ErrShortPassword = errors.New("auth: password too short")

	// ErrUnsupported is returned by optional Service operations whose backing
	// port does not implement the required optional interface.
	ErrUnsupported = errors.New("auth: operation not supported by the configured ports")

	// ErrCeremonyStoreRequired is returned by the WebAuthn Begin*/Finish*
	// methods (and by Service.Validate) when Config.RequireCeremonyStore is set
	// but no CeremonyStore was wired through WithExtensions.
	ErrCeremonyStoreRequired = errors.New("auth: webauthn ceremony store required but not configured")

	// ErrCeremonyTampered is returned when signed ceremony state (see
	// Config.CeremonySigningKey) is missing its signature, fails verification,
	// or has expired. It is joined with ErrWebAuthnVerificationFailed, so
	// callers that already map that sentinel keep working.
	ErrCeremonyTampered = errors.New("auth: webauthn ceremony state tampered or expired")

	// ErrCeremonyUserMismatch is returned by FinishWebAuthnRegistrationFor and
	// FinishWebAuthnLoginFor when the ceremony belongs to a different user
	// than the authenticated one. It is joined with
	// ErrWebAuthnVerificationFailed.
	ErrCeremonyUserMismatch = errors.New("auth: webauthn ceremony belongs to another user")

	// ErrKeyTooShort is returned when Config.BackupCodePepper or
	// Config.CeremonySigningKey is set but shorter than MinSecretKeyBytes.
	ErrKeyTooShort = errors.New("auth: secret key shorter than the 32-byte minimum")

	// ErrUnknownKeyVersion is returned when a stored value or a signature names
	// a key version the configured keyring does not hold (never configured or
	// already retired), and by Service.Validate for a keyring whose current
	// version has no key. It fails closed: nothing is decrypted or accepted
	// with a different key.
	ErrUnknownKeyVersion = errors.New("auth: unknown or retired key version")

	// ErrApplicationMismatch is returned when a credential was issued for one
	// application and is presented at another (or for another), including a
	// token whose client_id names a different application than the request.
	ErrApplicationMismatch = errors.New("auth: credential belongs to another application")
	// ErrNotMember is returned when a user may not enter the application the
	// call acts for: no active membership of an invite-only application, or a
	// membership of another pool. A sign-in and a refresh both refuse with it.
	ErrNotMember = errors.New("auth: user may not enter this application")
	// ErrSharedScopeDenied is returned when a credential or a personal access
	// token asks for pool scope that the pool's ceiling or the application's
	// isolated flag forbids.
	ErrSharedScopeDenied = errors.New("auth: shared scope denied by the pool")
)
