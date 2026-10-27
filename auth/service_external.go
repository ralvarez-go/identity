package auth

import (
	"context"
	"errors"
	"fmt"
)

// AuthenticateExternal implements ExternalAuthenticator.
func (s *Service) AuthenticateExternal(ctx context.Context, userID string, device DeviceInfo) (Result, error) {
	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Result{}, ErrInvalidCredentials
		}
		return Result{}, fmt.Errorf("auth: find external user: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return Result{}, ErrUserInactive
	}

	if identity.TOTPEnabled {
		preAuthToken, issueErr := s.issuePreAuth(ctx, identity.ID)
		if issueErr != nil {
			return Result{}, issueErr
		}
		return Result{PreAuthToken: preAuthToken, NeedsTwoFA: true, User: userInfoFrom(identity)}, nil
	}

	pair, err := s.IssueTokenPair(ctx, identity.ID, device)
	if err != nil {
		return Result{}, err
	}
	return Result{Pair: &pair, User: userInfoFrom(identity)}, nil
}
