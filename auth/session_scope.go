package auth

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/scope"
)

// SessionScope decides whether a credential minted for an application is
// shared with the other applications of its pool. It is the pool's
// session_scope narrowed by the application's isolated flag, satisfied by
// tenancy.Service; auth depends on this one-method port, never on tenancy.
//
// A deployment without it keeps the application scope: every credential is
// accepted only by the application that issued it.
type SessionScope interface {
	// Shared reports whether a credential issued at appID in poolID is shared.
	Shared(ctx context.Context, poolID, appID string) (bool, error)
}

// shared reports the shared bit for the credential a call would issue. It is
// false when no policy is wired or the call acts for no application (single
// pool), and the policy's error is returned so a missing pool or application
// fails closed instead of issuing an application-scoped credential by mistake.
func (s *Service) shared(ctx context.Context) (bool, error) {
	if s.sessionScope == nil || !scope.HasApplication(ctx) {
		return false, nil
	}

	shared, err := s.sessionScope.Shared(ctx, scope.Pool(ctx), scope.ApplicationID(ctx))
	if err != nil {
		return false, fmt.Errorf("auth: shared scope: %w", err)
	}

	return shared, nil
}

// sharedOrFalse is shared for the credential kinds that fail closed to the
// application scope instead of refusing the operation: an OTT or a remembered
// device is still useful inside the application that issued it.
func (s *Service) sharedOrFalse(ctx context.Context) bool {
	shared, err := s.shared(ctx)

	return err == nil && shared
}
