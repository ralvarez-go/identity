package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// SaveAccessToken implements auth.AccessTokenStore.
func (s *Store) SaveAccessToken(ctx context.Context, t auth.AccessToken) error {
	appID, err := s.applicationFor(ctx, t.UserID, t.AppID)
	if err != nil {
		return err
	}
	if err := s.q.SaveAccessToken(ctx, adb.SaveAccessTokenParams{
		ID:        t.ID,
		UserID:    t.UserID,
		Hash:      t.Hash,
		ExpiresAt: pgkit.Timestamptz(t.ExpiresAt),
		AppID:     appID,
		PoolID:    scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: save access token: %w", err)
	}
	return nil
}

// IsAccessTokenActive implements auth.AccessTokenStore.
func (s *Store) IsAccessTokenActive(ctx context.Context, id string) (bool, error) {
	active, err := s.q.IsAccessTokenActive(ctx, adb.IsAccessTokenActiveParams{
		ID: id, PoolID: scope.Pool(ctx), AppID: applicationOn(ctx),
	})
	if err != nil {
		return false, fmt.Errorf("postgres: is active access token: %w", err)
	}
	return active, nil
}

// FindAccessTokenOwner implements auth.AccessTokenOwnerFinder.
func (s *Store) FindAccessTokenOwner(ctx context.Context, id string) (string, error) {
	owner, err := s.q.FindAccessTokenOwner(ctx, adb.FindAccessTokenOwnerParams{
		ID: id, PoolID: scope.Pool(ctx),
	})
	if err != nil {
		return "", pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: find access token owner")
	}
	return owner, nil
}

// RevokeAccessToken implements auth.AccessTokenStore.
func (s *Store) RevokeAccessToken(ctx context.Context, id string) error {
	if err := s.q.RevokeAccessToken(ctx, adb.RevokeAccessTokenParams{
		ID: id, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: revoke access token: %w", err)
	}
	return nil
}

// RevokeAllAccessTokens implements auth.AccessTokenStore.
func (s *Store) RevokeAllAccessTokens(ctx context.Context, userID string) error {
	if err := s.q.RevokeAllAccessTokens(ctx, adb.RevokeAllAccessTokensParams{
		UserID: userID, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: revoke all access tokens: %w", err)
	}
	return nil
}

// SaveRefreshToken implements auth.RefreshTokenStore.
func (s *Store) SaveRefreshToken(ctx context.Context, t auth.RefreshToken) error {
	appID, err := s.applicationFor(ctx, t.UserID, t.AppID)
	if err != nil {
		return err
	}
	if err := s.q.SaveRefreshToken(ctx, adb.SaveRefreshTokenParams{
		ID:               t.ID,
		UserID:           t.UserID,
		RotatedFromID:    pgkit.OptUUID(t.RotatedFromID),
		Hash:             t.Hash,
		UserAgent:        t.UserAgent,
		Ip:               t.IP,
		CreatedAt:        pgkit.Timestamptz(t.CreatedAt),
		ExpiresAt:        pgkit.Timestamptz(t.ExpiresAt),
		SessionStartedAt: optTime(t.SessionStartedAt),
		AppID:            appID,
		PoolID:           scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: save refresh token: %w", err)
	}
	return nil
}

// FindRefreshTokenByHash implements auth.RefreshTokenStore.
func (s *Store) FindRefreshTokenByHash(ctx context.Context, hash string) (auth.RefreshToken, error) {
	row, err := s.q.FindRefreshTokenByHash(ctx, adb.FindRefreshTokenByHashParams{
		Hash: hash, PoolID: scope.Pool(ctx), AppID: applicationOn(ctx),
	})
	if err != nil {
		return auth.RefreshToken{}, pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: find refresh token")
	}
	return auth.RefreshToken{
		ID:            row.ID,
		UserID:        row.UserID,
		RotatedFromID: nullUUIDToStr(row.RotatedFromID),
		Hash:          row.Hash,
		UserAgent:     row.UserAgent,
		IP:            row.Ip,
		CreatedAt:     row.CreatedAt.Time,
		ExpiresAt:     row.ExpiresAt.Time,
		RevokedAt:     pgkit.TimePtr(row.RevokedAt),

		SessionStartedAt: row.SessionStartedAt.Time,
		Rotated:          row.Rotated,
		PoolID:           row.PoolID,
		AppID:            row.AppID,
		Shared:           row.Shared,
	}, nil
}

// RevokeRefreshToken implements auth.RefreshTokenStore.
func (s *Store) RevokeRefreshToken(ctx context.Context, id string) error {
	if err := s.q.RevokeRefreshToken(ctx, adb.RevokeRefreshTokenParams{
		ID: id, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: revoke refresh token: %w", err)
	}
	return nil
}

// RevokeAllRefreshTokens implements auth.RefreshTokenStore.
func (s *Store) RevokeAllRefreshTokens(ctx context.Context, userID string) error {
	if err := s.q.RevokeAllRefreshTokens(ctx, adb.RevokeAllRefreshTokensParams{
		UserID: userID, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: revoke all refresh tokens: %w", err)
	}
	return nil
}

// ListSessionsByUser implements auth.RefreshTokenStore.
func (s *Store) ListSessionsByUser(ctx context.Context, userID string) ([]auth.Session, error) {
	rows, err := s.q.ListSessionsByUser(ctx, adb.ListSessionsByUserParams{
		UserID: userID, PoolID: scope.Pool(ctx), AppID: applicationOn(ctx),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list sessions: %w", err)
	}
	sessions := make([]auth.Session, len(rows))
	for i, r := range rows {
		sessions[i] = auth.Session{
			ID:         r.ID,
			UserAgent:  r.UserAgent,
			IP:         r.Ip,
			CreatedAt:  r.CreatedAt.Time,
			LastUsedAt: r.LastUsedAt.Time,
		}
	}
	return sessions, nil
}

// RotateRefreshToken implements auth.RefreshTokenStore.
// The rotation is performed atomically by a CTE that UPDATE-revokes the old
// token and INSERT-inserts the new one WHERE the old token exists. Zero rows
// affected means the old token was already revoked, indicating token reuse.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash string, newToken auth.RefreshToken) error {
	appID, err := s.applicationFor(ctx, newToken.UserID, newToken.AppID)
	if err != nil {
		return err
	}
	tag, err := s.q.RotateRefreshToken(ctx, adb.RotateRefreshTokenParams{
		OldHash:          oldHash,
		ID:               newToken.ID,
		UserID:           newToken.UserID,
		RotatedFromID:    pgkit.OptUUID(newToken.RotatedFromID),
		Hash:             newToken.Hash,
		UserAgent:        newToken.UserAgent,
		Ip:               newToken.IP,
		CreatedAt:        pgkit.Timestamptz(newToken.CreatedAt),
		ExpiresAt:        pgkit.Timestamptz(newToken.ExpiresAt),
		SessionStartedAt: optTime(newToken.SessionStartedAt),
		AppID:            appID,
		PoolID:           scope.Pool(ctx),
	})
	if err != nil {
		return fmt.Errorf("postgres: rotate refresh token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrTokenReuse
	}
	return nil
}
