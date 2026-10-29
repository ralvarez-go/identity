package identity_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/pat"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/user"
)

func TestClassify(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want identity.Kind
	}{
		{"nil", nil, identity.KindUnknown},
		{"unknown", errors.New("boom"), identity.KindUnknown},
		{"no pool", fmt.Errorf("wrap: %w", scope.ErrNoPool), identity.KindUnknown},
		{"no application", scope.ErrNoApplication, identity.KindUnknown},
		{"unavailable", auth.ErrUnavailable, identity.KindUnavailable},
		{"locked out", auth.ErrLockedOut, identity.KindRateLimited},
		{"rate limited", &identity.RateLimitedError{RetryAfter: 1}, identity.KindRateLimited},
		{"challenge", auth.ErrChallengeRequired, identity.KindPreconditionRequired},
		{"stale session", auth.ErrStaleSession, identity.KindUnauthenticated},
		{"oauth state", auth.ErrOAuthStateInvalid, identity.KindInvalid},
		{"application mismatch", auth.ErrApplicationMismatch, identity.KindUnauthenticated},
		{"bad credentials", auth.ErrInvalidCredentials, identity.KindUnauthenticated},
		{"token revoked", fmt.Errorf("wrap: %w", auth.ErrTokenRevoked), identity.KindUnauthenticated},
		{"not a member", auth.ErrNotMember, identity.KindForbidden},
		{"shared scope denied", auth.ErrSharedScopeDenied, identity.KindForbidden},
		{"not permitted", tenancy.ErrNotPermitted, identity.KindForbidden},
		{"repoint", tenancy.ErrRepointNotAllowed, identity.KindForbidden},
		{"user inactive", auth.ErrUserInactive, identity.KindForbidden},
		{"not found", auth.ErrNotFound, identity.KindNotFound},
		{"user not found", user.ErrNotFound, identity.KindNotFound},
		{"pat not found", pat.ErrNotFound, identity.KindNotFound},
		{"tenancy app not found", tenancy.ErrApplicationNotFound, identity.KindNotFound},
		{"email taken", user.ErrEmailTaken, identity.KindConflict},
		{"pat revoked", pat.ErrRevoked, identity.KindConflict},
		{"invalid transition", user.ErrInvalidTransition, identity.KindConflict},
		{"invalid email", user.ErrInvalidEmail, identity.KindUnprocessable},
		{"invalid pat name", pat.ErrInvalidName, identity.KindUnprocessable},
		{"ceremony", auth.ErrCeremonyTampered, identity.KindUnprocessable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := identity.Classify(tt.err); got != tt.want {
				t.Errorf("Classify(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}
