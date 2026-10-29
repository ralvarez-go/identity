package identity

import (
	"errors"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/pat"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/user"
)

// The kinds a caller can act on. KindUnknown is a server-side failure.
const (
	KindUnknown              Kind = ""
	KindInvalid              Kind = "invalid"
	KindUnauthenticated      Kind = "unauthenticated"
	KindForbidden            Kind = "forbidden"
	KindNotFound             Kind = "not_found"
	KindConflict             Kind = "conflict"
	KindUnprocessable        Kind = "unprocessable"
	KindRateLimited          Kind = "rate_limited"
	KindUnavailable          Kind = "unavailable"
	KindPreconditionRequired Kind = "precondition_required"
)

// Kind is the transport-neutral class of a refusal. A transport maps one Kind
// to its own status or code once, instead of carrying a copy of the identity
// error table; identitygin and the RPC adapters both do that.
type Kind string

// Classify maps an error returned by the library to its transport-neutral
// Kind. Wrapped errors match, as errors.Is does. An error it does not know is
// KindUnknown: a transport answers a sanitized 500 and logs the error, never
// the error text.
//
// The order matters where two sentinels can be joined: the more specific
// refusal comes first.
func Classify(err error) Kind {
	switch {
	case err == nil:
		return KindUnknown

	// A call that lost the pool or the application on its context is a wiring
	// mistake in the serving process, not a client error.
	case errors.Is(err, scope.ErrNoPool), errors.Is(err, scope.ErrNoApplication):
		return KindUnknown

	case errors.Is(err, auth.ErrUnavailable):
		return KindUnavailable

	case errors.Is(err, auth.ErrLockedOut):
		return KindRateLimited
	case errors.Is(err, ErrRateLimited), isRateLimited(err):
		return KindRateLimited

	case errors.Is(err, auth.ErrChallengeRequired):
		return KindPreconditionRequired
	case errors.Is(err, auth.ErrStaleSession):
		return KindUnauthenticated

	case errors.Is(err, auth.ErrOAuthStateInvalid):
		return KindInvalid

	// A credential of another application (or pool) is answered like an
	// unknown one: 401, never a hint that the credential exists elsewhere.
	case errors.Is(err, auth.ErrApplicationMismatch):
		return KindUnauthenticated

	case errors.Is(err, auth.ErrInvalidCredentials),
		errors.Is(err, auth.ErrTokenInvalid),
		errors.Is(err, auth.ErrTokenExpired),
		errors.Is(err, auth.ErrTokenRevoked),
		errors.Is(err, auth.ErrTokenUsed),
		errors.Is(err, auth.ErrTokenReuse),
		errors.Is(err, auth.ErrTokenRotated),
		errors.Is(err, auth.ErrTOTPInvalid),
		errors.Is(err, auth.ErrBackupCodeInvalid),
		errors.Is(err, auth.ErrWebAuthnVerificationFailed),
		errors.Is(err, auth.ErrOAuthExchangeFailed),
		errors.Is(err, auth.ErrOAuthAccountNotLinked):
		return KindUnauthenticated

	case errors.Is(err, auth.ErrUserInactive),
		errors.Is(err, auth.ErrOAuthSignUpDisabled),
		errors.Is(err, auth.ErrImpersonated),
		errors.Is(err, auth.ErrImpersonationDenied),
		errors.Is(err, auth.ErrNotMember),
		errors.Is(err, auth.ErrSharedScopeDenied),
		errors.Is(err, tenancy.ErrNotPermitted),
		errors.Is(err, tenancy.ErrRepointNotAllowed):
		return KindForbidden

	case errors.Is(err, auth.ErrNotFound),
		errors.Is(err, auth.ErrRoleNotFound),
		errors.Is(err, auth.ErrPermissionNotFound),
		errors.Is(err, auth.ErrCredentialNotFound),
		errors.Is(err, auth.ErrAccountNotFound),
		errors.Is(err, auth.ErrOAuthProviderUnknown),
		errors.Is(err, user.ErrNotFound),
		errors.Is(err, pat.ErrNotFound),
		errors.Is(err, tenancy.ErrPoolNotFound),
		errors.Is(err, tenancy.ErrApplicationNotFound),
		errors.Is(err, tenancy.ErrMembershipNotFound):
		return KindNotFound

	case errors.Is(err, auth.ErrNotImpersonating):
		return KindConflict

	case errors.Is(err, auth.ErrEmailTaken),
		errors.Is(err, user.ErrEmailTaken),
		errors.Is(err, auth.ErrRoleCodeTaken),
		errors.Is(err, auth.ErrPermissionCodeTaken),
		errors.Is(err, auth.ErrAccountAlreadyLinked):
		return KindConflict

	case errors.Is(err, auth.ErrTOTPAlreadyEnabled),
		errors.Is(err, auth.ErrTOTPNotEnabled),
		errors.Is(err, auth.ErrLastSignInMethod),
		errors.Is(err, user.ErrInvalidTransition),
		errors.Is(err, user.ErrStateConflict),
		errors.Is(err, pat.ErrRevoked),
		errors.Is(err, pat.ErrExpired),
		errors.Is(err, tenancy.ErrPoolCodeTaken),
		errors.Is(err, tenancy.ErrApplicationCodeTaken),
		errors.Is(err, tenancy.ErrPoolInUse),
		errors.Is(err, tenancy.ErrApplicationProtected):
		return KindConflict

	case errors.Is(err, user.ErrInvalidEmail),
		errors.Is(err, auth.ErrPasswordBreached),
		errors.Is(err, auth.ErrPasswordDenied),
		errors.Is(err, pat.ErrInvalidName),
		errors.Is(err, pat.ErrInvalidExpiry),
		errors.Is(err, auth.ErrOAuthReturnToNotTrusted),
		errors.Is(err, auth.ErrCeremonyStoreRequired),
		errors.Is(err, auth.ErrCeremonyTampered),
		errors.Is(err, auth.ErrCeremonyUserMismatch),
		errors.Is(err, auth.ErrTooManyCredentials),
		errors.Is(err, auth.ErrPasswordTooLong):
		return KindUnprocessable
	}

	return KindUnknown
}

// isRateLimited reports whether err is a rate-limit refusal carrying its own
// retry-after.
func isRateLimited(err error) bool {
	var limited *RateLimitedError
	return errors.As(err, &limited)
}
