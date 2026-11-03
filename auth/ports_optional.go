package auth

import (
	"context"
	"time"
)

// TOTPReplayGuard is an OPTIONAL port that makes each accepted TOTP code
// single-use within its validity window. It is type-asserted on the
// PreAuthStore given to NewService, or supplied via Extensions; when absent, a
// code can be replayed while its time step is valid (today's behavior, and a
// warning is logged once on first use).
type TOTPReplayGuard interface {
	// ClaimTOTPCode atomically records that userID used code. It returns
	// claimed=false when the same user/code pair was already claimed. The
	// service passes the code already normalized (see normalizeTOTPCode: six
	// ASCII digits, no padding), so implementations can key on it verbatim.
	ClaimTOTPCode(ctx context.Context, userID, code string) (claimed bool, err error)
}

// PermCacheEpoch is an OPTIONAL extension of PermCachePort that closes the
// stale-set race: a permission set read from the database just before an
// invalidation must not be written back after it. The service captures the
// epoch BEFORE the database read (GetWithEpoch) and stores with SetIfEpoch,
// which only writes while the epoch is unchanged. The epoch is opaque; it must
// change on Invalidate(userID) and on InvalidateAll. Type-asserted on the
// PermCachePort given to NewService.
type PermCacheEpoch interface {
	// GetWithEpoch is Get plus the current epoch, which is returned even on a
	// miss.
	GetWithEpoch(ctx context.Context, userID string) (perms []string, ok bool, epoch string, err error)

	// SetIfEpoch stores perms only when the epoch still equals epoch, and
	// reports whether it did.
	SetIfEpoch(
		ctx context.Context,
		userID string,
		perms []string,
		ttl time.Duration,
		epoch string,
	) (stored bool, err error)
}

// PermCacheInvalidator is an OPTIONAL extension of PermCachePort, implemented
// by caches that can drop every cached permission set at once. It is
// type-asserted on the PermCachePort given to NewService.
type PermCacheInvalidator interface {
	// InvalidateAll drops every cached permission set.
	InvalidateAll(ctx context.Context) error
}

// AttemptCounter is an OPTIONAL extension of AttemptLimiter that exposes the
// current failure count, letting the service enforce Config.MaxTwoFAAttempts
// independently of the limiter's own threshold. Type-asserted on the limiter.
type AttemptCounter interface {
	// Attempts returns the recorded failure count for key (0 when none).
	Attempts(ctx context.Context, key string) (int, error)
}

// AttemptWindowReporter is an OPTIONAL extension of AttemptLimiter: how long the
// window of key still runs, so a caller can say when to retry instead of leaving
// it to guess. The service wraps ErrLockedOut in a LockedOutError with it when
// the limiter offers it. Type-asserted on the limiter.
type AttemptWindowReporter interface {
	// RetryAfter returns the time left in key's window, zero when it has none or
	// the window does not run (no failures recorded).
	RetryAfter(ctx context.Context, key string) (time.Duration, error)
}

// AttemptIncrementer is an OPTIONAL extension of AttemptLimiter that
// atomically increments the failure counter and returns the new count. The
// service uses it to count second-factor attempts BEFORE validating a code, so
// parallel guesses cannot exceed Config.MaxTwoFAAttempts. Without it the
// service falls back to check / validate / RecordFailure, which is racy.
// Type-asserted on the limiter.
type AttemptIncrementer interface {
	// IncrementAttempts atomically records one attempt for key (arming the
	// window on the first) and returns the resulting count.
	IncrementAttempts(ctx context.Context, key string) (int, error)
}

// AttemptGate is an OPTIONAL extension of AttemptLimiter that counts an attempt
// and applies the lockout in one atomic step, before the password is verified.
//
// The service no longer consults it: counting before the verification also
// charged the attempts that succeeded, so a burst of correct sign-ins from one
// address was refused with ErrLockedOut (see the login path in
// service_login.go). Password sign-ins count failures after verification and
// serialize the attempts of one address and client IP, which keeps parallel
// guessing inside the same limit without charging the winners. The interface
// stays so an implementation that exposes record-first counting to its own
// callers keeps compiling.
type AttemptGate interface {
	// BeginAttempt atomically counts one attempt for key (arming the window
	// on the first) and returns ErrLockedOut when the new count is above the
	// limiter's maximum.
	BeginAttempt(ctx context.Context, key string) error
}

// AccessTokenOwnerFinder is an OPTIONAL capability of an AccessTokenStore: naming the user an access token was
// issued to. Logout uses it to act only on a token whose owner belongs to the pool the call is scoped to (see
// package scope), so another pool's caller holding a token id gets the answer for an unknown one. It is
// type-asserted on the access store given to NewService; a store without it, or one that answers ErrUnsupported,
// keeps the previous behavior of revoking by id with no pool check, which is only correct for a deployment with a
// single pool. The Postgres Store implements it, and the Valkey AccessTokenProjector forwards it.
type AccessTokenOwnerFinder interface {
	// FindAccessTokenOwner returns the id of the user the access token id was issued to, or ErrNotFound.
	FindAccessTokenOwner(ctx context.Context, id string) (userID string, err error)
}

// TokenPruner is an OPTIONAL capability of a token store: it deletes the tokens
// that expired a while ago. Access, refresh and one-time token rows are never
// removed otherwise, so a deployment runs it from a periodic retention job (the
// Postgres Store implements it). Nothing calls it for you.
type TokenPruner interface {
	// PruneTokens deletes the access, refresh and one-time tokens that expired
	// before the cutoff, at most batch rows per statement (a non-positive batch
	// takes the store's default), and reports how many of each it removed. It stops
	// early with what it did so far when ctx ends.
	PruneTokens(ctx context.Context, before time.Time, batch int) (TokenPruneResult, error)
}

// TokenPruneResult counts the rows a TokenPruner removed.
type TokenPruneResult struct {
	AccessTokens  int64
	RefreshTokens int64
	OneTimeTokens int64
}

// CeremonyStore is an OPTIONAL port that makes WebAuthn ceremonies
// single-use and server-held. When configured (via Extensions), Begin*
// persists the ceremony and stamps its ID; Finish* consumes it by ID, taking
// the state and user from the store rather than trusting the caller.
//
// WITHOUT a CeremonyStore the ceremony (challenge state and user) is held by
// the CALLER between Begin* and Finish*: by default it is unsigned,
// replayable within the adapter's timeout, and a client that controls it can
// downgrade UserVerification. That legacy caller-held mode is DEPRECATED: it
// keeps working, but configure a CeremonyStore in production (enforce it with
// Config.RequireCeremonyStore and Service.Validate), or at least set
// Config.CeremonySigningKey so the state is HMAC-signed and tampering is
// rejected. A warning is logged once when a WebAuthn ceremony starts without
// a store.
type CeremonyStore interface {
	// SaveCeremony stores the ceremony under id for ttl.
	SaveCeremony(ctx context.Context, id, userID string, state []byte, ttl time.Duration) error

	// TakeCeremony atomically returns and deletes the ceremony. ok=false when
	// absent, expired, or already consumed.
	TakeCeremony(ctx context.Context, id string) (userID string, state []byte, ok bool, err error)
}

// ScopedCeremonyStore is the optional extension of CeremonyStore that also
// keeps the pool and application that began the ceremony, so a stored
// WebAuthn ceremony cannot be finished elsewhere.
type ScopedCeremonyStore interface {
	SaveCeremonyScoped(ctx context.Context, id, userID, poolID, appID string, state []byte, ttl time.Duration) error
	TakeCeremonyScoped(ctx context.Context, id string) (
		userID, poolID, appID string, state []byte, ok bool, err error,
	)
}

// SecretBox is an OPTIONAL port encrypting TOTP secrets at rest. The AES-GCM
// implementation lives in auth/totp. Secrets written while a box is configured
// carry a version prefix; unprefixed (legacy) secrets are read as plaintext.
// A box that also implements KeyedSecretBox supports key rotation.
type SecretBox interface {
	// Seal encrypts plain into a printable string.
	Seal(plain string) (string, error)

	// Open reverses Seal.
	Open(sealed string) (string, error)
}

// KeyedSecretBox is a SecretBox holding several key versions: Seal uses
// CurrentVersion and OpenVersion reads a value sealed with any version still
// in the keyring. The TOTP sealer records the version in the stored prefix
// (enc:v<N>:), so rotating is adding a key, making it current, and re-sealing
// stored secrets lazily (TOTPSealer.Reseal). A plain SecretBox is version 1.
type KeyedSecretBox interface {
	SecretBox

	// CurrentVersion is the version Seal writes with.
	CurrentVersion() int

	// OpenVersion decrypts a value sealed with the given version. It returns
	// ErrUnknownKeyVersion when the keyring holds no such version.
	OpenVersion(version int, sealed string) (string, error)
}

// TOTPVerifier verifies a TOTP code for a user, applying replay protection
// when a TOTPReplayGuard is configured. It is deliberately not part of
// Authenticator; *Service implements it and callers type-assert.
type TOTPVerifier interface {
	// VerifyTOTPCode checks code against secret (as stored, possibly sealed)
	// and, when valid, claims it so it cannot be reused. Use it for the
	// enable-TOTP confirmation step.
	VerifyTOTPCode(ctx context.Context, userID, secret, code string) (bool, error)
}

// TOTPSecretSealer encrypts a TOTP secret for storage (no-op without a
// SecretBox). Type-asserted on *Service by callers.
type TOTPSecretSealer interface {
	SealTOTPSecret(secret string) (string, error)
}

// BackupCodeRegenerator replaces a user's recovery codes without disabling
// TOTP. Type-asserted on *Service by callers.
type BackupCodeRegenerator interface {
	// RegenerateBackupCodes generates and stores a fresh set and returns the
	// raw codes (show once). Returns ErrTOTPNotEnabled when the user has no
	// TOTP enabled.
	RegenerateBackupCodes(ctx context.Context, userID string) ([]string, error)
}

// PermCacheAllInvalidator drops every cached permission set. Call it after
// role/permission mutations (SetRolePermission, RemoveRolePermission,
// UpdateRole, DeleteRole). Type-asserted on *Service by callers.
//
// Invalidation is best-effort: the mutation is already committed, so callers
// should log a failure (or join it into the returned error) rather than
// roll back or report the mutation as failed; the TTL bounds staleness.
type PermCacheAllInvalidator interface {
	InvalidateAllPermCache(ctx context.Context) error
}

// LegacyBackupCodeCounter is an optional BackupCodeStore capability: how many
// stored backup codes are outside the keyring form (h3:v<N>:). A deployment
// without a pepper stores every code as a bare SHA-256, and one that rotated
// from the unversioned pepper still has its h2: rows; the count is what tells
// the operator when the legacy readers can go. Both shipped stores implement
// it (the in-memory one has no pools, so it counts every code).
type LegacyBackupCodeCounter interface {
	// CountLegacyBackupCodes counts the stored codes whose hash does not start
	// with "h3:v".
	CountLegacyBackupCodes(ctx context.Context) (int, error)
}

// Total is the number of rows removed.
func (r TokenPruneResult) Total() int64 {
	return r.AccessTokens + r.RefreshTokens + r.OneTimeTokens
}
