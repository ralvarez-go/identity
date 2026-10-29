package auth

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/scope"
)

// EntryChecker decides whether a user may enter an application. It is the
// membership gate of L0-4, satisfied by tenancy.Service.CanEnter: the auth
// domain depends on this narrow port, never on tenancy.
//
// Implementations return nil to allow entry and any error to deny it, and deny
// on a failure they cannot classify: the gate fails closed. A denial is
// reported to the caller as ErrNotMember with the checker's error joined, so a
// consumer that maps tenancy.ErrNotPermitted keeps working.
type EntryChecker interface {
	// CanEnter reports whether userID, a user of poolID, may use appID.
	CanEnter(ctx context.Context, userID, poolID, appID string) error
}

// entry runs the membership gate when one is wired and the call acts for an
// application. A call with no application on the context (single-pool mode)
// has no application to enter and skips the check.
func (s *Service) entry(ctx context.Context, userID string) error {
	if s.entryCheck == nil || !scope.HasApplication(ctx) {
		return nil
	}
	if err := s.entryCheck.CanEnter(ctx, userID, scope.Pool(ctx), scope.ApplicationID(ctx)); err != nil {
		return fmt.Errorf("%w: %w", ErrNotMember, err)
	}

	return nil
}
