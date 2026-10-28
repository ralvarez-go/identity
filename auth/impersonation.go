package auth

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrImpersonated is returned for an action that must not run under an
	// impersonation token (claims with an Actor): changing sign-in credentials,
	// deleting the account, impersonating again. RequireFresh returns it too, so
	// every action gated on a fresh session refuses an impersonation, which proves
	// nothing about the user having just signed in.
	ErrImpersonated = errors.New("auth: not allowed while impersonating")

	// ErrImpersonationDenied is returned when an administrator may not
	// impersonate the target: themselves, another administrator, or a hook's
	// veto.
	ErrImpersonationDenied = errors.New("auth: impersonation not allowed")

	// ErrNotImpersonating is returned by EndImpersonation for claims that are an
	// ordinary session.
	ErrNotImpersonating = errors.New("auth: not an impersonation session")
)

// ImpersonationAuthenticator is an OPTIONAL capability of an Authenticator:
// minting an access token that acts as another user. It has no refresh token, so
// it dies with the access token's lifetime. Callers type-assert, as for the other
// optional capabilities. Service implements it.
type ImpersonationAuthenticator interface {
	// IssueImpersonation returns an access token for userID whose Claims.Actor is
	// actorID. It checks that userID may sign in (ErrUserInactive otherwise).
	// Whether actorID may impersonate userID is the caller's decision.
	IssueImpersonation(ctx context.Context, actorID, userID string) (AccessToken, error)
}

// IssueImpersonation implements ImpersonationAuthenticator.
func (s *Service) IssueImpersonation(ctx context.Context, actorID, userID string) (AccessToken, error) {
	identity, err := s.lookup.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return AccessToken{}, ErrNotFound
		}

		return AccessToken{}, fmt.Errorf("auth: find impersonated user: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return AccessToken{}, ErrUserInactive
	}
	claims := Claims{Subject: userID, UserID: userID, Actor: actorID, AuthTime: time.Now()}
	access, err := s.issueImpersonationAccess(ctx, userID, claims)
	if err != nil {
		return AccessToken{}, fmt.Errorf("auth: issue impersonation: %w", err)
	}
	if err := s.access.SaveAccessToken(ctx, access); err != nil {
		return AccessToken{}, fmt.Errorf("auth: save impersonation token: %w", err)
	}

	return access, nil
}

// issueImpersonationAccess mints the impersonation token through the shorter
// Config.ImpersonationTTL when set, the issuer's access lifetime otherwise.
func (s *Service) issueImpersonationAccess(
	ctx context.Context,
	userID string,
	claims Claims,
) (AccessToken, error) {
	if s.cfg.ImpersonationTTL <= 0 {
		access, err := s.issuer.IssueAccess(ctx, userID, claims)
		if err != nil {
			return AccessToken{}, fmt.Errorf("auth: issue access: %w", err)
		}

		return access, nil
	}
	issuer, ok := s.issuer.(AccessTokenTTLIssuer)
	if !ok {
		return AccessToken{}, fmt.Errorf(
			"%w: Config.ImpersonationTTL needs an issuer implementing IssueAccessFor", ErrUnsupported)
	}

	access, err := issuer.IssueAccessFor(ctx, userID, claims, s.cfg.ImpersonationTTL)
	if err != nil {
		return AccessToken{}, fmt.Errorf("auth: issue access with ttl: %w", err)
	}

	return access, nil
}

// checkImpersonationTTL is the startup gate for Config.ImpersonationTTL.
func (s *Service) checkImpersonationTTL() error {
	switch {
	case s.cfg.ImpersonationTTL < 0:
		return fmt.Errorf("%w: Config.ImpersonationTTL must not be negative", ErrUnsupported)
	case s.cfg.ImpersonationTTL > 0:
		if _, ok := s.issuer.(AccessTokenTTLIssuer); !ok {
			return fmt.Errorf(
				"%w: Config.ImpersonationTTL needs an issuer implementing IssueAccessFor", ErrUnsupported)
		}
	}

	return nil
}
