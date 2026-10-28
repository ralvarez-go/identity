package identity

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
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

// LoginOutcome values.
const (
	LoginSucceeded          LoginOutcome = "success"
	LoginInvalidCredentials LoginOutcome = "invalid_credentials"
	LoginLockedOut          LoginOutcome = "locked_out"
	LoginChallengeRequired  LoginOutcome = "challenge_required"
	LoginInactive           LoginOutcome = "inactive"
	LoginTwoFARequired      LoginOutcome = "two_fa_required"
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
	if a.cfg.observer == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			a.logger().ErrorContext(ctx, "identity: observer panicked", slog.Any("panic", r))
		}
	}()
	fn(a.cfg.observer)
}

// loginOutcome maps a sign-in result or error to an observation.
func loginOutcome(err error, result auth.Result, twoFA bool) LoginOutcome {
	switch {
	case err == nil && twoFA:
		return LoginSucceeded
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
