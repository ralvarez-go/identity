package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// ValidateAccess implements Authenticator.
func (s *Service) ValidateAccess(ctx context.Context, raw string) (Claims, error) {
	claims, err := s.issuer.ValidateAccess(ctx, raw)
	if err != nil {
		return Claims{}, fmt.Errorf("auth: validate access: %w", err)
	}

	active, err := s.access.IsAccessTokenActive(ctx, claims.TokenID)
	if err != nil {
		return Claims{}, fmt.Errorf("auth: check revocation: %w", err)
	}
	if !active {
		return Claims{}, ErrTokenRevoked
	}

	return claims, nil
}

// Refresh implements Authenticator.
//
// A revoked token presented here is treated as theft (ErrTokenReuse, every
// session of the user revoked) only when it was already rotated into a child.
// A token revoked explicitly (Logout, RevokeSession, LogoutOthers) returns
// ErrTokenRevoked and leaves the user's other sessions alone. The account is
// re-checked, so disabled or unverified users get ErrUserInactive.
func (s *Service) Refresh(ctx context.Context, rawRefresh string, device DeviceInfo) (TokenPair, error) {
	oldHash := tokenhash.Sum(rawRefresh)

	old, err := s.refresh.FindRefreshTokenByHash(ctx, oldHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TokenPair{}, ErrTokenInvalid
		}
		return TokenPair{}, fmt.Errorf("auth: find refresh token: %w", err)
	}
	if old.RevokedAt != nil {
		return TokenPair{}, s.revokedRefreshErr(ctx, old)
	}
	if time.Now().After(old.ExpiresAt) {
		return TokenPair{}, ErrTokenExpired
	}
	started := old.SessionStartedAt
	if started.IsZero() {
		started = old.CreatedAt
	}
	if s.cfg.MaxSessionAge > 0 && !started.IsZero() && time.Since(started) > s.cfg.MaxSessionAge {
		_ = s.refresh.RevokeRefreshToken(ctx, old.ID)
		return TokenPair{}, ErrTokenExpired
	}

	identity, err := s.lookup.FindByID(ctx, old.UserID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TokenPair{}, ErrTokenInvalid
		}
		return TokenPair{}, fmt.Errorf("auth: find by id: %w", err)
	}
	if identity.Disabled || !identity.Verified {
		return TokenPair{}, ErrUserInactive
	}

	newAccess, err := s.issuer.IssueAccess(ctx, old.UserID, Claims{
		Subject: old.UserID, UserID: old.UserID, AuthTime: started,
	})
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue access: %w", err)
	}

	newRT, err := s.issuer.IssueRefresh(ctx, old.UserID, device)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue refresh: %w", err)
	}
	newRT.RotatedFromID = &old.ID
	newRT.SessionStartedAt = started

	if err := s.refresh.RotateRefreshToken(ctx, oldHash, newRT); err != nil {
		if errors.Is(err, ErrTokenReuse) {
			// Lost a race: re-read to tell a concurrent rotation (theft
			// signal) from a concurrent explicit revoke.
			cur, findErr := s.refresh.FindRefreshTokenByHash(ctx, oldHash)
			if findErr == nil && !cur.Rotated {
				return TokenPair{}, ErrTokenRevoked
			}
			s.revokeFamily(ctx, old.UserID)
		}
		return TokenPair{}, fmt.Errorf("auth: rotate token: %w", err)
	}

	if err := s.access.SaveAccessToken(ctx, newAccess); err != nil {
		return TokenPair{}, fmt.Errorf("auth: save access token: %w", err)
	}

	return TokenPair{Access: newAccess.Raw, Refresh: newRT.Raw}, nil
}

// revokedRefreshErr classifies a presented revoked refresh token.
func (s *Service) revokedRefreshErr(ctx context.Context, old RefreshToken) error {
	if !old.Rotated {
		return ErrTokenRevoked
	}
	s.revokeFamily(ctx, old.UserID)
	return fmt.Errorf("auth: rotate token: %w", ErrTokenReuse)
}

// revokeFamily is the token-theft response: drop every session of the user.
func (s *Service) revokeFamily(ctx context.Context, userID string) {
	_ = s.refresh.RevokeAllRefreshTokens(ctx, userID)
	_ = s.access.RevokeAllAccessTokens(ctx, userID)
}

// IssueTokenPair implements Authenticator.
func (s *Service) IssueTokenPair(ctx context.Context, userID string, device DeviceInfo) (TokenPair, error) {
	access, err := s.issuer.IssueAccess(ctx, userID, Claims{
		Subject: userID, UserID: userID, AuthTime: time.Now(),
	})
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue access: %w", err)
	}
	if saveAccessErr := s.access.SaveAccessToken(ctx, access); saveAccessErr != nil {
		return TokenPair{}, fmt.Errorf("auth: save access token: %w", saveAccessErr)
	}

	rt, refreshErr := s.issuer.IssueRefresh(ctx, userID, device)
	if refreshErr != nil {
		return TokenPair{}, fmt.Errorf("auth: issue refresh: %w", refreshErr)
	}
	if saveRefreshErr := s.refresh.SaveRefreshToken(ctx, rt); saveRefreshErr != nil {
		return TokenPair{}, fmt.Errorf("auth: save refresh token: %w", saveRefreshErr)
	}

	return TokenPair{Access: access.Raw, Refresh: rt.Raw}, nil
}
