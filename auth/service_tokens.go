package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/scope"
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
	if err := s.checkSharedAccess(ctx, claims.TokenID); err != nil {
		return Claims{}, err
	}

	return claims, nil
}

// Refresh implements Authenticator.
//
// A revoked token presented here is treated as theft (ErrTokenReuse, every
// session of the user revoked) only when it was already rotated into a child,
// and not within Config.RefreshReuseGrace of that rotation (ErrTokenRotated,
// nothing revoked).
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
	if old.Shared {
		accepted, sharedErr := s.shared(ctx)
		if sharedErr != nil || !accepted {
			return TokenPair{}, ErrTokenInvalid
		}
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

	// Every refresh re-checks membership, so suspending a membership cuts the
	// session at its next rotation; access tokens end by TTL.
	if err := s.entry(ctx, old.UserID); err != nil {
		return TokenPair{}, err
	}
	shared, err := s.shared(ctx)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: session scope: %w", err)
	}
	appID, poolID := scope.ApplicationID(ctx), scope.Pool(ctx)

	newAccess, err := s.issuer.IssueAccess(ctx, old.UserID, Claims{
		Subject: old.UserID, UserID: old.UserID, AuthTime: started,
	})
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue access: %w", err)
	}
	newAccess.AppID, newAccess.PoolID, newAccess.Shared = appID, poolID, shared

	newRT, err := s.issuer.IssueRefresh(ctx, old.UserID, device)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue refresh: %w", err)
	}
	newRT.RotatedFromID = &old.ID
	newRT.SessionStartedAt = started
	newRT.AppID, newRT.PoolID, newRT.Shared = appID, poolID, shared

	if err := s.refresh.RotateRefreshToken(ctx, oldHash, newRT); err != nil {
		if errors.Is(err, ErrTokenReuse) {
			if lost := s.rotationLost(ctx, old.UserID, oldHash); lost != nil {
				return TokenPair{}, lost
			}
		}
		return TokenPair{}, fmt.Errorf("auth: rotate token: %w", err)
	}

	if err := s.access.SaveAccessToken(ctx, newAccess); err != nil {
		return TokenPair{}, fmt.Errorf("auth: save access token: %w", err)
	}

	return TokenPair{Access: newAccess.Raw, Refresh: newRT.Raw}, nil
}

// rotationLost classifies a rotation that lost a race: it re-reads the token to
// tell a concurrent explicit revoke (ErrTokenRevoked) and a concurrent rotation
// inside Config.RefreshReuseGrace (ErrTokenRotated), neither of which revokes
// anything, from a real concurrent rotation, the theft signal, which revokes the
// user's sessions and returns nil so the caller reports the reuse.
func (s *Service) rotationLost(ctx context.Context, userID, oldHash string) error {
	cur, err := s.refresh.FindRefreshTokenByHash(ctx, oldHash)
	switch {
	case err == nil && !cur.Rotated:
		return ErrTokenRevoked
	case err == nil && s.withinReuseGrace(cur):
		return ErrTokenRotated
	}
	s.revokeFamily(ctx, userID)

	return nil
}

// revokedRefreshErr classifies a presented revoked refresh token.
func (s *Service) revokedRefreshErr(ctx context.Context, old RefreshToken) error {
	if !old.Rotated {
		return ErrTokenRevoked
	}
	if s.withinReuseGrace(old) {
		return ErrTokenRotated
	}
	s.revokeFamily(ctx, old.UserID)
	return fmt.Errorf("auth: rotate token: %w", ErrTokenReuse)
}

// withinReuseGrace reports whether t, a rotated token, was rotated no longer ago
// than Config.RefreshReuseGrace. A rotated token's RevokedAt is its rotation
// time. Without a window, or without a rotation time, it is false.
func (s *Service) withinReuseGrace(t RefreshToken) bool {
	return s.cfg.RefreshReuseGrace > 0 && t.RevokedAt != nil && time.Since(*t.RevokedAt) <= s.cfg.RefreshReuseGrace
}

// revokeFamily is the token-theft response: drop every session of the user.
func (s *Service) revokeFamily(ctx context.Context, userID string) {
	_ = s.refresh.RevokeAllRefreshTokens(ctx, userID)
	_ = s.access.RevokeAllAccessTokens(ctx, userID)
}

// IssueTokenPair implements Authenticator. The membership gate runs first: a
// user who may not enter the application on the context gets ErrNotMember and
// no credential is minted.
func (s *Service) IssueTokenPair(ctx context.Context, userID string, device DeviceInfo) (TokenPair, error) {
	if err := s.entry(ctx, userID); err != nil {
		return TokenPair{}, err
	}
	shared, err := s.shared(ctx)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: session scope: %w", err)
	}
	appID, poolID := scope.ApplicationID(ctx), scope.Pool(ctx)
	access, err := s.issuer.IssueAccess(ctx, userID, Claims{
		Subject: userID, UserID: userID, AuthTime: time.Now(),
	})
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: issue access: %w", err)
	}
	access.AppID, access.PoolID, access.Shared = appID, poolID, shared
	if saveAccessErr := s.access.SaveAccessToken(ctx, access); saveAccessErr != nil {
		return TokenPair{}, fmt.Errorf("auth: save access token: %w", saveAccessErr)
	}

	rt, refreshErr := s.issuer.IssueRefresh(ctx, userID, device)
	if refreshErr != nil {
		return TokenPair{}, fmt.Errorf("auth: issue refresh: %w", refreshErr)
	}
	rt.AppID, rt.PoolID, rt.Shared = appID, poolID, shared
	if saveRefreshErr := s.refresh.SaveRefreshToken(ctx, rt); saveRefreshErr != nil {
		return TokenPair{}, fmt.Errorf("auth: save refresh token: %w", saveRefreshErr)
	}

	return TokenPair{Access: access.Raw, Refresh: rt.Raw}, nil
}

// checkSharedAccess refuses a shared access token whose pool no longer allows
// sharing or whose application became isolated after the token was minted. The
// Postgres store applies the same rule in SQL; this covers adapters that do
// not, and the memory one.
func (s *Service) checkSharedAccess(ctx context.Context, tokenID string) error {
	finder, ok := s.access.(AccessTokenSharedFinder)
	if !ok {
		return nil
	}
	shared, err := finder.IsAccessTokenShared(ctx, tokenID)
	if err != nil {
		return fmt.Errorf("auth: check token scope: %w", err)
	}
	if !shared {
		return nil
	}
	accepted, err := s.shared(ctx)
	if err != nil {
		return fmt.Errorf("auth: check token scope: %w", err)
	}
	if !accepted {
		return ErrTokenInvalid
	}

	return nil
}
