package identity

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"go.ralva.dev/identity/v3/auth"
)

// LoginMethod values.
const (
	LoginMethodPassword  LoginMethod = "password"
	LoginMethodPasskey   LoginMethod = "passkey"
	LoginMethodOAuth     LoginMethod = "oauth"
	LoginMethodMagicLink LoginMethod = "magic_link"
	LoginMethodEmailCode LoginMethod = "email_code"
	LoginMethodUnknown   LoginMethod = "unknown"
)

// LoginOutcome values. The two_fa_ ones describe the second-factor step, which
// completes a login rather than starting one.
const (
	LoginSucceeded          LoginOutcome = "success"
	LoginInvalidCredentials LoginOutcome = "invalid_credentials" //nolint:gosec // observability outcome label, not a credential
	LoginLockedOut          LoginOutcome = "locked_out"
	LoginChallengeRequired  LoginOutcome = "challenge_required"
	LoginInactive           LoginOutcome = "inactive"
	LoginTwoFARequired      LoginOutcome = "two_fa_required"
	LoginTwoFAInvalid       LoginOutcome = "two_fa_invalid"
	LoginTwoFAExpired       LoginOutcome = "two_fa_expired"
	LoginFailed             LoginOutcome = "failed"
)

// RefreshOutcome values.
const (
	RefreshSucceeded RefreshOutcome = "success"
	RefreshRotated   RefreshOutcome = "rotated"
	RefreshReuse     RefreshOutcome = "reuse"
	RefreshExpired   RefreshOutcome = "expired"
	RefreshInvalid   RefreshOutcome = "invalid"
	RefreshFailed    RefreshOutcome = "failed"
)

// ImpersonationAction values.
const (
	ImpersonationStarted ImpersonationAction = "start"
	ImpersonationEnded   ImpersonationAction = "end"
)

// HashAlgorithm values. The label is read from the stored hash, so a deployment
// migrating from bcrypt to Argon2id sees both.
const (
	HashAlgorithmArgon2id HashAlgorithm = "argon2id"
	HashAlgorithmBcrypt   HashAlgorithm = "bcrypt"
	HashAlgorithmUnknown  HashAlgorithm = "unknown"
)

// HashOperation values.
const (
	HashOperationHash   HashOperation = "hash"
	HashOperationVerify HashOperation = "verify"
)

// PasswordHashOutcome values.
const (
	PasswordHashSucceeded PasswordHashOutcome = "success"
	PasswordHashFailed    PasswordHashOutcome = "failed"
)

// LoginMethod identifies how a user proved the first factor.
type LoginMethod string

// LoginOutcome is the result of one sign-in attempt. Credential failures are
// outcomes, not infrastructure errors, so a dashboard can separate a typo from
// an outage.
type LoginOutcome string

// RefreshOutcome is the result of one refresh attempt.
type RefreshOutcome string

// ImpersonationAction is the start or the end of an impersonation.
type ImpersonationAction string

// HashAlgorithm identifies the algorithm of a stored password hash.
type HashAlgorithm string

// HashOperation is what the hasher was asked to do.
type HashOperation string

// PasswordHashOutcome is the result of a hash or verification.
type PasswordHashOutcome string

// LoginObservation is one sign-in attempt.
type LoginObservation struct {
	Method   LoginMethod
	Outcome  LoginOutcome
	Duration time.Duration
	// TwoFA is true when the second factor completed this sign-in.
	TwoFA bool
}

// RefreshObservation is one access-token refresh.
type RefreshObservation struct {
	Outcome  RefreshOutcome
	Duration time.Duration
}

// ImpersonationObservation is the start or the end of an impersonation.
type ImpersonationObservation struct {
	Action ImpersonationAction
}

// PasswordHashObservation is one password hash or verification, timed around
// the hasher itself so the number is the hasher's work and not the use case's.
// The password port carries no context, so these observations arrive with a
// background one: they are metrics, not spans.
type PasswordHashObservation struct {
	Algorithm HashAlgorithm
	Operation HashOperation
	Outcome   PasswordHashOutcome
	Duration  time.Duration
}

// observedHasher reports how long each hash and verification takes. It wraps
// the configured hasher before the auth service sees it, so every use case that
// sets or checks a password is covered without timing the work one by one.
type observedHasher struct {
	observer Observer
	logger   *slog.Logger
	inner    auth.PasswordHasher
	// limit is the wrapped hasher's MaxPasswordBytes, or the port default when
	// it does not implement PasswordLengthLimiter.
	limit int
}

// Observer receives best-effort telemetry from the use cases. It is optional
// and must never affect the request: the service calls it synchronously,
// recovers a panic it raises and logs it. Do not block in an implementation.
//
// The observation carries no email, IP or user id: a metric label with any of
// them would be unbounded and personal.
type Observer interface {
	// Login is called once per sign-in attempt, including a pending second
	// factor and a refused credential.
	Login(ctx context.Context, ev LoginObservation)
	// Refresh is called once per refresh attempt.
	Refresh(ctx context.Context, ev RefreshObservation)
	// Impersonate is called when an impersonation starts or ends.
	Impersonate(ctx context.Context, ev ImpersonationObservation)
}

// PasswordHashObserver is the optional second half of the telemetry port: an
// Observer that also implements it receives how long each password hash and
// verification takes, which is what sizes a memory-hard hasher. Keeping it
// separate leaves the three-method Observer a stable contract.
type PasswordHashObserver interface {
	// PasswordHash is called after every hash and verification the configured
	// hasher performs. ctx is context.Background(): the hasher port has none.
	PasswordHash(ctx context.Context, ev PasswordHashObservation)
}

// WithObserver registers the telemetry observer. A nil observer is ignored.
func WithObserver(observer Observer) Option {
	return func(cfg *Config) {
		if observer != nil {
			cfg.observer = observer
		}
	}
}

// observe runs fn against the configured observer, recovering and logging a
// panic so telemetry never fails the request. A nil observer is a no-op.
func (a *Service) observe(ctx context.Context, fn func(Observer)) {
	observeWith(ctx, a.cfg.observer, a.logger(), fn)
}

// observeWith is observe for the callers that run before the Service exists,
// such as the hasher decorator.
func observeWith(ctx context.Context, observer Observer, logger *slog.Logger, fn func(Observer)) {
	if observer == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	defer func() {
		if r := recover(); r != nil {
			logger.ErrorContext(ctx, "identity: observer panicked", slog.Any("panic", r))
		}
	}()
	fn(observer)
}

// loginOutcome maps a sign-in result or error to an observation.
func loginOutcome(err error, result auth.Result) LoginOutcome {
	switch {
	case err == nil && result.NeedsTwoFA:
		return LoginTwoFARequired
	case err == nil:
		return LoginSucceeded
	case errors.Is(err, auth.ErrInvalidCredentials),
		errors.Is(err, auth.ErrTOTPInvalid),
		errors.Is(err, auth.ErrBackupCodeInvalid):
		return LoginInvalidCredentials
	case errors.Is(err, auth.ErrLockedOut):
		return LoginLockedOut
	case errors.Is(err, auth.ErrChallengeRequired):
		return LoginChallengeRequired
	case errors.Is(err, auth.ErrUserInactive):
		return LoginInactive
	default:
		return LoginFailed
	}
}

// twoFAOutcome maps a second-factor result to an observation. The failures keep
// their own outcomes: a wrong code and a spent pre-auth token are not a wrong
// password, and a dashboard that added them up would mix the two steps.
func twoFAOutcome(err error) LoginOutcome {
	switch {
	case err == nil:
		return LoginSucceeded
	case errors.Is(err, auth.ErrTOTPInvalid), errors.Is(err, auth.ErrBackupCodeInvalid):
		return LoginTwoFAInvalid
	case errors.Is(err, auth.ErrTokenInvalid), errors.Is(err, auth.ErrTokenExpired):
		return LoginTwoFAExpired
	case errors.Is(err, auth.ErrLockedOut):
		return LoginLockedOut
	case errors.Is(err, auth.ErrUserInactive):
		return LoginInactive
	default:
		return LoginFailed
	}
}

// refreshOutcome maps a refresh error to an observation.
func refreshOutcome(err error) RefreshOutcome {
	switch {
	case err == nil:
		return RefreshSucceeded
	case errors.Is(err, auth.ErrTokenRotated):
		return RefreshRotated
	case errors.Is(err, auth.ErrTokenReuse):
		return RefreshReuse
	case errors.Is(err, auth.ErrTokenExpired):
		return RefreshExpired
	case errors.Is(err, auth.ErrTokenInvalid), errors.Is(err, auth.ErrTokenRevoked):
		return RefreshInvalid
	default:
		return RefreshFailed
	}
}

// newObservedHasher wraps h. The decorator always offers the length limit, so
// the auth service keeps treating the hasher as one that raises the bcrypt cap.
func newObservedHasher( //nolint:ireturn // a decorator keeps the port's type
	h auth.PasswordHasher,
	observer Observer,
	logger *slog.Logger,
) auth.PasswordHasher {
	limit := auth.MaxPasswordBytes
	if l, ok := h.(auth.PasswordLengthLimiter); ok {
		limit = l.MaxPasswordBytes()
	}

	return &observedHasher{observer: observer, logger: logger, inner: h, limit: limit}
}

// Hash implements auth.PasswordHasher.
func (h *observedHasher) Hash(plain string) (string, error) {
	start := time.Now()
	hash, err := h.inner.Hash(plain)
	h.report(HashOperationHash, hashAlgorithm(hash), err, start)

	return hash, err //nolint:wrapcheck // the decorator forwards the hasher's error unchanged
}

// Verify implements auth.PasswordHasher.
func (h *observedHasher) Verify(plain, hash string) error {
	start := time.Now()
	err := h.inner.Verify(plain, hash)
	h.report(HashOperationVerify, hashAlgorithm(hash), err, start)

	return err //nolint:wrapcheck // the decorator forwards the hasher's error unchanged
}

// NeedsRehash implements auth.PasswordHasher.
func (h *observedHasher) NeedsRehash(hash string) bool {
	return h.inner.NeedsRehash(hash)
}

// MaxPasswordBytes implements auth.PasswordLengthLimiter.
func (h *observedHasher) MaxPasswordBytes() int {
	return h.limit
}

// report sends one observation. The password port carries no context, so the
// observation arrives with a background one; it is a metric, not a span.
func (h *observedHasher) report(op HashOperation, algorithm HashAlgorithm, err error, start time.Time) {
	hashes, ok := h.observer.(PasswordHashObserver)
	if !ok {
		return
	}
	outcome := PasswordHashSucceeded
	if err != nil {
		outcome = PasswordHashFailed
	}
	ctx := context.Background()
	observeWith(ctx, h.observer, h.logger, func(_ Observer) {
		hashes.PasswordHash(ctx, PasswordHashObservation{
			Algorithm: algorithm,
			Operation: op,
			Outcome:   outcome,
			Duration:  time.Since(start),
		})
	})
}

// hashAlgorithm reads the algorithm from a stored hash. A format this build
// does not write is unknown rather than guessed.
func hashAlgorithm(hash string) HashAlgorithm {
	switch {
	case strings.HasPrefix(hash, "$argon2id$"):
		return HashAlgorithmArgon2id
	case strings.HasPrefix(hash, "$2a$"),
		strings.HasPrefix(hash, "$2b$"),
		strings.HasPrefix(hash, "$2y$"):
		return HashAlgorithmBcrypt
	default:
		return HashAlgorithmUnknown
	}
}
