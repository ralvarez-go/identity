package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// SaveOTT implements auth.OTTStore.
func (s *Store) SaveOTT(ctx context.Context, t auth.OneTimeToken) error {
	appID, err := s.applicationFor(ctx, t.UserID, t.AppID)
	if err != nil {
		return err
	}
	if err := s.q.SaveOTT(ctx, adb.SaveOTTParams{
		ID:        t.ID,
		UserID:    t.UserID,
		Kind:      t.Kind,
		Hash:      t.Hash,
		ExpiresAt: pgkit.Timestamptz(t.ExpiresAt),
		AppID:     appID,
		PoolID:    scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: save OTT: %w", err)
	}
	return nil
}

// FindOTTByHash implements auth.OTTStore.
func (s *Store) FindOTTByHash(ctx context.Context, hash string, kind auth.OTTKind) (auth.OneTimeToken, error) {
	row, err := s.q.FindOTTByHash(ctx, adb.FindOTTByHashParams{
		Hash: hash, Kind: kind, PoolID: scope.Pool(ctx), AppID: applicationOn(ctx),
	})
	if err != nil {
		return auth.OneTimeToken{}, pgkit.MapNoRows(err, auth.ErrNotFound, "postgres: find OTT")
	}
	return auth.OneTimeToken{
		ID:        row.ID,
		UserID:    row.UserID,
		Kind:      row.Kind,
		Hash:      row.Hash,
		ExpiresAt: row.ExpiresAt.Time,
		UsedAt:    pgkit.TimePtr(row.UsedAt),
		PoolID:    row.PoolID,
		AppID:     row.AppID,
		Shared:    row.Shared,
	}, nil
}

// MarkOTTUsed implements auth.OTTStore.
func (s *Store) MarkOTTUsed(ctx context.Context, id string) error {
	n, err := s.q.MarkOTTUsed(ctx, adb.MarkOTTUsedParams{ID: id, PoolID: scope.Pool(ctx)})
	if err != nil {
		return fmt.Errorf("postgres: mark OTT used: %w", err)
	}
	if n == 0 {
		return auth.ErrTokenUsed
	}
	return nil
}

// RevokeOTTsByUser implements auth.OTTRevoker: it marks every unused one-time
// token of userID and kind as used.
func (s *Store) RevokeOTTsByUser(ctx context.Context, userID string, kind auth.OTTKind) error {
	if err := s.q.RevokeOTTsByUser(ctx, adb.RevokeOTTsByUserParams{
		UserID: userID, Kind: kind, PoolID: scope.Pool(ctx),
	}); err != nil {
		return fmt.Errorf("postgres: revoke OTTs by user: %w", err)
	}
	return nil
}
