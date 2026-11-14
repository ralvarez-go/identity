package gin

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	identity "go.ralva.dev/identity/v3"
	identityauth "go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/pat"
	"go.ralva.dev/identity/v3/user"

	"go.ralva.dev/lib/http/rest/problem"
)

// errorRule maps a sentinel to a response status and a fixed, client-safe
// message where the generic message of its Kind would lose what happened; the
// error text itself never reaches the client.
type errorRule struct {
	message string
	targets []error
	status  int
}

// kindRule maps a transport-neutral Kind to its status and client-safe message.
// identity.Classify decides the Kind; this table decides how REST answers it. A
// new sentinel only needs a Kind, not a copy of every list.
type kindRule struct {
	message string
	status  int
}

// messageRules are checked in order; the first match wins.
func messageRules() []errorRule {
	return []errorRule{
		{
			status:  http.StatusServiceUnavailable,
			message: "temporarily unavailable",
			targets: []error{identityauth.ErrUnavailable},
		},
		{
			status:  http.StatusTooManyRequests,
			message: "too many failed attempts",
			targets: []error{identityauth.ErrLockedOut},
		},
		{
			status:  http.StatusPreconditionRequired,
			message: "challenge required",
			targets: []error{identityauth.ErrChallengeRequired},
		},
		{status: http.StatusTooManyRequests, message: "too many requests", targets: []error{identity.ErrRateLimited}},
		{
			status:  http.StatusUnauthorized,
			message: "re-authentication required",
			targets: []error{identityauth.ErrStaleSession},
		},
		{
			status:  http.StatusBadRequest,
			message: "invalid or expired request",
			targets: []error{identityauth.ErrOAuthStateInvalid},
		},
		{status: http.StatusUnauthorized, message: msgUnauthorized, targets: []error{
			identityauth.ErrInvalidCredentials,
			identityauth.ErrTokenInvalid,
			identityauth.ErrTokenExpired,
			identityauth.ErrTokenRevoked,
			identityauth.ErrTokenUsed,
			identityauth.ErrTokenReuse,
			identityauth.ErrTokenRotated,
			identityauth.ErrTOTPInvalid,
			identityauth.ErrBackupCodeInvalid,
			identityauth.ErrWebAuthnVerificationFailed,
			identityauth.ErrOAuthExchangeFailed,
			identityauth.ErrOAuthAccountNotLinked}},
		{
			status:  http.StatusForbidden,
			message: "account inactive or unverified",
			targets: []error{identityauth.ErrUserInactive},
		},
		{
			status:  http.StatusForbidden,
			message: "sign-up is disabled",
			targets: []error{identityauth.ErrOAuthSignUpDisabled},
		},
		{status: http.StatusForbidden, message: msgImpersonating, targets: []error{identityauth.ErrImpersonated}},
		{
			status:  http.StatusForbidden,
			message: "impersonation not allowed",
			targets: []error{identityauth.ErrImpersonationDenied},
		},
		{status: http.StatusNotFound, message: "not found", targets: []error{
			identityauth.ErrNotFound, identityauth.ErrRoleNotFound, identityauth.ErrPermissionNotFound,
			identityauth.ErrCredentialNotFound, identityauth.ErrAccountNotFound, identityauth.ErrOAuthProviderUnknown,
			user.ErrNotFound, pat.ErrNotFound,
		}},
		{status: http.StatusConflict, message: "not impersonating", targets: []error{identityauth.ErrNotImpersonating}},
		{status: http.StatusConflict, message: "already exists", targets: []error{
			identityauth.ErrEmailTaken, user.ErrEmailTaken, identityauth.ErrRoleCodeTaken,
			identityauth.ErrPermissionCodeTaken, identityauth.ErrAccountAlreadyLinked,
		}},
		{status: http.StatusConflict, message: "conflicts with the current state", targets: []error{
			identityauth.ErrTOTPAlreadyEnabled, identityauth.ErrTOTPNotEnabled, identityauth.ErrLastSignInMethod,
			user.ErrInvalidTransition,
			pat.ErrRevoked, pat.ErrExpired,
		}},
		{status: http.StatusUnprocessableEntity, message: "invalid input", targets: []error{
			user.ErrInvalidEmail,
			identityauth.ErrPasswordBreached,
			identityauth.ErrPasswordDenied,
			pat.ErrInvalidName,
			pat.ErrInvalidExpiry,
			identityauth.ErrOAuthReturnToNotTrusted}},
	}
}

// kindRules are the defaults per Kind.
func kindRules() map[identity.Kind]kindRule {
	return map[identity.Kind]kindRule{
		identity.KindInvalid:              {status: http.StatusBadRequest, message: "invalid or expired request"},
		identity.KindUnauthenticated:      {status: http.StatusUnauthorized, message: msgUnauthorized},
		identity.KindForbidden:            {status: http.StatusForbidden, message: "forbidden"},
		identity.KindNotFound:             {status: http.StatusNotFound, message: "not found"},
		identity.KindConflict:             {status: http.StatusConflict, message: "conflicts with the current state"},
		identity.KindUnprocessable:        {status: http.StatusUnprocessableEntity, message: "invalid input"},
		identity.KindRateLimited:          {status: http.StatusTooManyRequests, message: "too many requests"},
		identity.KindUnavailable:          {status: http.StatusServiceUnavailable, message: "temporarily unavailable"},
		identity.KindPreconditionRequired: {status: http.StatusPreconditionRequired, message: "challenge required"},
		identity.KindUnknown:              {status: http.StatusInternalServerError, message: msgInternal},
	}
}

// ErrorProblem translates an error returned by identity into an RFC 9457
// problem. identity.Classify decides the class (401, 403, 404, 409, 422, 428,
// 429, 503) and messageRules refines the message where the generic one would
// hide what happened. Anything classified as unknown is a sanitized 500
// carrying no error text. Wrapped errors match.
//
// identity reports a too-short password as a plain formatted error with no
// sentinel, so it cannot be recognized here: map it with WithErrorMapper.
func ErrorProblem(err error) problem.Problem {
	for _, rule := range messageRules() {
		for _, target := range rule.targets {
			if errors.Is(err, target) {
				return problem.FromStatus(rule.status, rule.message)
			}
		}
	}
	rule, ok := kindRules()[identity.Classify(err)]
	if !ok {
		return problem.FromStatus(http.StatusInternalServerError, msgInternal)
	}

	return problem.FromStatus(rule.status, rule.message)
}

// AbortError aborts the request with the response ErrorProblem (or the
// WithErrorMapper mapper) gives for err: RFC 9457 under WithProblem, the
// {"status","message"} body otherwise. A 429 carries Retry-After when
// WithRetryAfter is set. An unmapped error is logged and answered with a
// sanitized 500; WithInternalError replaces that response, WithForbidden the
// 403.
func AbortError(c *gin.Context, err error, opts ...Option) {
	cfg := newConfig(opts)

	p, ok := problem.Problem{}, false
	if cfg.mapper != nil {
		p, ok = cfg.mapper(err)
	}
	if !ok {
		p = ErrorProblem(err)
	}

	switch {
	case p.Status == http.StatusTooManyRequests:
		if wait := cfg.retryAfterFor(err); wait > 0 {
			c.Header("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		}
	case p.Status == http.StatusForbidden && cfg.forbidden != nil:
		cfg.forbidden(c)
		c.Abort()

		return
	case p.Status >= http.StatusInternalServerError || p.Status == 0:
		cfg.logger.ErrorContext(c.Request.Context(), "identitygin: unmapped error",
			"path", c.Request.URL.Path, "error", err)
		if cfg.internalError != nil {
			cfg.internalError(c)
			c.Abort()

			return
		}
	}

	cfg.respondProblem(c, p)
}

// retryAfterFor is how long a 429 for err tells the client to wait: the delay
// the error carries (identity.RateLimitedError, or the lockout's own window when
// identity says how much of it is left) when it has one, the WithRetryAfter value
// otherwise, zero for none.
func (cfg *config) retryAfterFor(err error) time.Duration {
	var limited *identity.RateLimitedError
	if errors.As(err, &limited) && limited.RetryAfter > 0 {
		return limited.RetryAfter
	}
	var locked *identityauth.LockedOutError
	if errors.As(err, &locked) && locked.RetryAfter() > 0 {
		return locked.RetryAfter()
	}

	return cfg.retryAfter
}
