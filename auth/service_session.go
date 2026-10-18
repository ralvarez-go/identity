package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// Logout implements Authenticator. It revokes accessTokenID (when one is given)
// and the refresh token presented. Caveat: a refresh token that was already ROTATED has been
// replaced by a child, and revoking the stale one does not revoke the access
// tokens issued from the rotation; those stay valid until they expire (plus
// the verifier's leeway). Use LogoutAll to cut every token of a user.
//
// Both tokens are resolved in the pool the call is scoped to (package scope): one that belongs to a user of
// another pool is answered like an unknown one, with nil and nothing revoked. A single-pool deployment never
// scopes a call, so every user is in the default pool and nothing changes for it. The access token id is only
// checked when the access store implements AccessTokenOwnerFinder.
func (s *Service) Logout(ctx context.Context, accessTokenID, rawRefreshToken string) error {
	// An empty id means the caller has no access token to retire (it expired, or was never presented):
	// the session is still ended through its refresh token.
	if accessTokenID != "" {
		if revokeErr := s.revokeAccessTokenInScope(ctx, accessTokenID); revokeErr != nil {
			return revokeErr
		}
	}
	refreshHash := tokenhash.Sum(rawRefreshToken)
	rt, findErr := s.refresh.FindRefreshTokenByHash(ctx, refreshHash)
	if findErr != nil {
		if errors.Is(findErr, ErrNotFound) {
			s.missInScope(ctx)

			return nil // already gone — that's fine
		}
		return fmt.Errorf("auth: find refresh token: %w", findErr)
	}
	// A session of another pool is as good as gone: only its own pool can end it.
	if inScope, err := s.userInScope(ctx, rt.UserID); err != nil || !inScope {
		return err
	}
	if err := s.refresh.RevokeRefreshToken(ctx, rt.ID); err != nil {
		return fmt.Errorf("auth: revoke refresh token: %w", err)
	}
	return nil
}

// LogoutAll implements Authenticator.
func (s *Service) LogoutAll(ctx context.Context, userID string) error {
	if revokeAccessErr := s.access.RevokeAllAccessTokens(ctx, userID); revokeAccessErr != nil {
		return fmt.Errorf("auth: revoke all access tokens: %w", revokeAccessErr)
	}
	if revokeRefreshErr := s.refresh.RevokeAllRefreshTokens(ctx, userID); revokeRefreshErr != nil {
		return fmt.Errorf("auth: revoke all refresh tokens: %w", revokeRefreshErr)
	}
	return nil
}

// LogoutOthers implements Authenticator. It is NOT atomic: access tokens are
// revoked, then the session list is read and each other session revoked one by
// one. A concurrent Refresh of another session can rotate its token between
// the listing and the revoke and leave a live child. Callers needing a hard
// cut should use LogoutAll and re-issue.
func (s *Service) LogoutOthers(ctx context.Context, userID, currentRefreshToken string) error {
	keepID, err := s.currentSessionID(ctx, userID, currentRefreshToken)
	if err != nil {
		return err
	}
	if keepID == "" {
		return s.LogoutAll(ctx, userID)
	}

	if revokeAccessErr := s.access.RevokeAllAccessTokens(ctx, userID); revokeAccessErr != nil {
		return fmt.Errorf("auth: revoke all access tokens: %w", revokeAccessErr)
	}
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("auth: list sessions for logout others: %w", err)
	}
	for _, sess := range sessions {
		if sess.ID == keepID {
			continue
		}
		if err := s.refresh.RevokeRefreshToken(ctx, sess.ID); err != nil {
			return fmt.Errorf("auth: revoke session: %w", err)
		}
	}
	return nil
}

// ListSessions implements Authenticator.
func (s *Service) ListSessions(ctx context.Context, userID, currentRefreshToken string) ([]Session, error) {
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("auth: list sessions: %w", err)
	}
	currentID, err := s.currentSessionID(ctx, userID, currentRefreshToken)
	if err != nil {
		return nil, err
	}
	if currentID == "" {
		return sessions, nil
	}
	for i, sess := range sessions {
		if sess.ID == currentID {
			sessions[i].Current = true
		}
	}
	return sessions, nil
}

// currentSessionID resolves the caller's raw refresh token to its session ID
// (the refresh_tokens row ID). It returns "" — not an error — when there is no
// usable current session: the token is empty, unknown, revoked, expired, or
// belongs to another user.
func (s *Service) currentSessionID(ctx context.Context, userID, rawRefresh string) (string, error) {
	if rawRefresh == "" {
		return "", nil
	}
	rt, err := s.refresh.FindRefreshTokenByHash(ctx, tokenhash.Sum(rawRefresh))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", nil
		}
		return "", fmt.Errorf("auth: find current refresh token: %w", err)
	}
	if rt.UserID != userID || rt.RevokedAt != nil || time.Now().After(rt.ExpiresAt) {
		return "", nil
	}
	return rt.ID, nil
}

// RevokeSession implements Authenticator. It revokes the session's refresh
// token only: access tokens already issued for that session are not revoked
// (they are not linked to a session) and stay valid until they expire, plus
// the verifier's leeway. Keep access-token TTLs short, or use LogoutAll.
func (s *Service) RevokeSession(ctx context.Context, userID, sessionID string) error {
	sessions, err := s.refresh.ListSessionsByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("auth: list sessions for revoke: %w", err)
	}
	for _, sess := range sessions {
		if sess.ID == sessionID {
			if err := s.refresh.RevokeRefreshToken(ctx, sessionID); err != nil {
				return fmt.Errorf("auth: revoke session: %w", err)
			}
			return nil
		}
	}
	return ErrNotFound
}
