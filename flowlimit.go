package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"go.ralva.dev/lib/ratelimit"

	"go.ralva.dev/identity/v3/scope"
)

// The flows that can be limited. They are the ones where every request costs
// something (a mail sent, an account row written) whether or not it fails, so
// the failed-attempt lockout (auth.AttemptLimiter) does not cover them. Login
// and the second factor keep that lockout.
const (
	// FlowRegister limits Register, per email address.
	FlowRegister Flow = "register"
	// FlowPasswordReset limits RequestPasswordReset, per email address.
	FlowPasswordReset Flow = "password-reset"
	// FlowResendVerification limits ResendVerification, per email address.
	FlowResendVerification Flow = "resend-verification"
	// FlowEmailChange limits RequestEmailChange, per user.
	FlowEmailChange Flow = "email-change"
	// FlowMagicLink limits RequestMagicLink, per email address.
	FlowMagicLink Flow = "magic-link"
	// FlowEmailCode limits RequestEmailCode, per email address.
	FlowEmailCode Flow = "email-code"
	// FlowOAuthCallback limits FinishOAuth, per provider and client address
	// (DeviceInfo.IP): a cap on the code exchanges one client makes the service
	// send to that provider, so no client can spend another's budget. Calls with
	// no address share one budget per provider. It is charged once the state and
	// binding check out, so a request with a made-up state cannot spend it.
	FlowOAuthCallback Flow = "oauth-callback"
	// FlowServiceToken is the service-account token exchange, keyed by client id.
	FlowServiceToken Flow = "service-token"
	// FlowInvite limits InviteUser and ResendInvitation, per email address.
	FlowInvite Flow = "invite"
	// FlowAcceptInvite limits AcceptInvitation, per token hash prefix or caller key.
	FlowAcceptInvite Flow = "accept-invite"
)

// ErrRateLimited is matched (errors.Is) by the error a limited flow returns.
// The concrete error is a *RateLimitedError carrying the flow and how long to
// wait; map it to 429 with a Retry-After header.
var ErrRateLimited = errors.New("app: rate limited")

// Flow names a use case that can carry its own request-rate limit. It is the
// key WithFlowLimit takes; a flow without a limiter is unlimited, as before.
type Flow string

// RateLimitedError is the error a flow returns when its limit is spent.
type RateLimitedError struct {
	Flow Flow
	// RetryAfter is how long until the key is likely to be allowed again.
	RetryAfter time.Duration
}

// Error implements error.
func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("app: rate limited: %s, retry after %s", e.Flow, e.RetryAfter.Round(time.Second))
}

// Is makes errors.Is(err, ErrRateLimited) match.
func (e *RateLimitedError) Is(target error) bool {
	return target == ErrRateLimited
}

// WithFlowLimit limits flow with l, a ratelimit.Limiter such as
// ratelimit/memory or ratelimit/valkey built from ratelimit.PerWindow (for
// example PerWindow(3, time.Hour) for three password-reset mails an hour per
// address). A spent limit makes the use case return a *RateLimitedError
// (errors.Is ErrRateLimited) before it does any work.
//
// The key is charged before the account is looked up, so a limited address
// looks the same whether or not it has an account, and the limit cannot be used
// to enumerate accounts. The key holds the flow, the pool in scope and the
// address (lower-cased and trimmed), or the user id for FlowEmailChange.
//
// A limiter failure lets the request through and is logged (ratelimit.FailOpen):
// an outage of the limiter's store must not stop people from recovering their
// accounts. A nil limiter is ignored. The last limiter registered for a flow
// wins.
//
// The limit is per address, so someone who knows an address can spend its
// budget and make a real owner's request fail for the window; keep the budget
// generous enough that the owner's own retries fit, and rely on the
// IP-keyed limit at the HTTP layer for volume.
func WithFlowLimit(flow Flow, l ratelimit.Limiter) Option {
	return func(c *Config) {
		if l == nil {
			return
		}
		if c.flowLimits == nil {
			c.flowLimits = make(map[Flow]ratelimit.Limiter)
		}
		c.flowLimits[flow] = l
	}
}

// wrapFlowLimits returns the configured limiters wrapped so an outage fails
// open, logging under logger. It never shares the Config's map.
func wrapFlowLimits(limits map[Flow]ratelimit.Limiter, logger *slog.Logger) map[Flow]ratelimit.Limiter {
	if len(limits) == 0 {
		return nil
	}
	wrapped := make(map[Flow]ratelimit.Limiter, len(limits))
	for flow, l := range limits {
		// The key holds an address, so it is not logged.
		wrapped[flow] = ratelimit.FailOpen(l, func(ctx context.Context, _ string, err error) {
			if logger == nil {
				logger = slog.Default()
			}
			logger.WarnContext(ctx, "identity: flow limiter failed, letting the request through",
				slog.String("flow", string(flow)), slog.Any("error", err))
		})
	}

	return wrapped
}

// allowFlow charges subject against flow's limiter and returns a
// *RateLimitedError when it is spent. A flow with no limiter is always allowed.
func (a *Service) allowFlow(ctx context.Context, flow Flow, subject string) error {
	l := a.flowLimits[flow]
	if l == nil {
		return nil
	}
	key := "identity:flow:" + string(flow) + ":" + scope.Pool(ctx) + ":" +
		strings.ToLower(strings.TrimSpace(subject))
	result, _ := l.Allow(ctx, key) // FailOpen never returns an error
	if result.Allowed {
		return nil
	}

	return &RateLimitedError{Flow: flow, RetryAfter: result.RetryAfter}
}
