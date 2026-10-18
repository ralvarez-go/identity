package auth

import (
	"context"
	"errors"
	"fmt"
)

// absentUserID is a valid UUID no user has. A lookup that misses spends one probe of it, so the answer for a token
// that does not exist costs the same round trips as the answer for one that belongs to another pool.
const absentUserID = "00000000-0000-0000-0000-000000000000"

// userInScope reports whether userID is a user of the pool the call is scoped to (see package scope). A user the
// lookup cannot find, deleted ones included, is out of scope. Only a failing lookup is an error.
func (s *Service) userInScope(ctx context.Context, userID string) (bool, error) {
	if s.lookup == nil {
		return true, nil // no lookup, no way to tell the pool: the unscoped behavior of 2.12
	}
	if _, err := s.lookup.FindByID(ctx, userID); err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}

		return false, fmt.Errorf("auth: find token owner: %w", err)
	}

	return true, nil
}

// missInScope spends the lookup an existing token would have, so a miss is not faster than a cross-pool hit.
// The answer is ignored.
func (s *Service) missInScope(ctx context.Context) {
	if s.lookup == nil {
		return
	}
	_, _ = s.lookup.FindByID(ctx, absentUserID)
}

// revokeAccessTokenInScope revokes the access token when its owner belongs to the scoped pool. A token of another
// pool is treated as unknown: nothing is revoked and no error is returned.
func (s *Service) revokeAccessTokenInScope(ctx context.Context, id string) error {
	if s.owners == nil {
		return s.revokeAccessToken(ctx, id)
	}
	owner, err := s.owners.FindAccessTokenOwner(ctx, id)
	switch {
	case errors.Is(err, ErrUnsupported):
		return s.revokeAccessToken(ctx, id)
	case errors.Is(err, ErrNotFound):
		s.missInScope(ctx)

		return nil
	case err != nil:
		return fmt.Errorf("auth: find access token owner: %w", err)
	}
	inScope, err := s.userInScope(ctx, owner)
	if err != nil || !inScope {
		return err
	}

	return s.revokeAccessToken(ctx, id)
}

func (s *Service) revokeAccessToken(ctx context.Context, id string) error {
	if err := s.access.RevokeAccessToken(ctx, id); err != nil {
		return fmt.Errorf("auth: revoke access token: %w", err)
	}

	return nil
}
