package identity

import (
	"context"
	"errors"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// The refusals the library reports. None of them is a credential failure.
const (
	ScopeNoPool              ScopeRefusalKind = "no_pool"
	ScopeNoApplication       ScopeRefusalKind = "no_application"
	ScopeApplicationMismatch ScopeRefusalKind = "application_mismatch"
	ScopeNotMember           ScopeRefusalKind = "not_member"
)

// The use cases that can refuse a call for a scope reason. They are the
// Operation of a ScopeRefusalObservation, so a dashboard groups by a name the
// library owns instead of parsing free text.
const (
	ScopeOperationLogin          ScopeOperation = "login"
	ScopeOperationCompleteTwoFA  ScopeOperation = "complete_two_fa"
	ScopeOperationRefresh        ScopeOperation = "refresh"
	ScopeOperationValidateAccess ScopeOperation = "validate_access"
)

// ScopeRefusalKind names why a call was refused before it could act on a
// tenant. They are the detection signals of the hardening: a busy no_pool or
// no_application count means a serving path forgot its tenant.
type ScopeRefusalKind string

// ScopeOperation names the use case that was refused.
type ScopeOperation string

// ScopeRefusalObservation is one refused call.
type ScopeRefusalObservation struct {
	Kind ScopeRefusalKind
	// Operation names the use case that was refused.
	Operation ScopeOperation
	// Pooled is true when the instance runs in multi-pool mode, so a missing
	// pool was a wiring mistake rather than a single-pool default.
	Pooled bool
}

// ScopeObserver is the optional telemetry half of Observer: an Observer that
// also implements it is told about every scope refusal. Keeping it separate
// leaves the three-method Observer a stable contract, as PasswordHashObserver
// does.
type ScopeObserver interface {
	// ScopeRefused is called once per refused call.
	ScopeRefused(ctx context.Context, ev ScopeRefusalObservation)
}

// ScopeRefusals reports how many calls were refused for a scope reason since
// the service was built. It is the counter a dashboard alerts on when it is not
// zero in a single-pool instance, or when it grows in a multi-pool one.
func (a *Service) ScopeRefusals() uint64 {
	return a.scopeRefusals.Load()
}

// observeScopeRefusal reports err when it is a scope refusal and counts it.
func (a *Service) observeScopeRefusal(ctx context.Context, operation ScopeOperation, err error) {
	kind, ok := scopeRefusalKind(err)
	if !ok {
		return
	}
	a.scopeRefusals.Add(1)
	a.observe(ctx, func(o Observer) {
		if scopeObserver, ok := o.(ScopeObserver); ok {
			scopeObserver.ScopeRefused(ctx, ScopeRefusalObservation{
				Kind: kind, Operation: operation, Pooled: a.cfg.MultiPool,
			})
		}
	})
}

// scopeRefusalKind classifies a refusal, or reports false when err is not one.
func scopeRefusalKind(err error) (ScopeRefusalKind, bool) {
	switch {
	case errors.Is(err, scope.ErrNoPool):
		return ScopeNoPool, true
	case errors.Is(err, scope.ErrNoApplication):
		return ScopeNoApplication, true
	case errors.Is(err, auth.ErrApplicationMismatch):
		return ScopeApplicationMismatch, true
	case errors.Is(err, auth.ErrNotMember):
		return ScopeNotMember, true
	default:
		return "", false
	}
}
