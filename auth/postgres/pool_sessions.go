package postgres

import (
	"context"
	"fmt"
	"math"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/auth"
	adb "go.ralva.dev/identity/v3/auth/postgres/db"
)

// ListSessionsByPool implements auth.PoolSessionStore.
func (s *Store) ListSessionsByPool(
	ctx context.Context, poolID, afterID string, limit int,
) ([]auth.PoolSession, error) {
	rows, err := s.q.ListSessionsByPool(ctx, adb.ListSessionsByPoolParams{
		PoolID: poolID, AfterID: afterID, PageLimit: int32(min(max(limit, 0), math.MaxInt32)),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list sessions by pool: %w", err)
	}
	out := make([]auth.PoolSession, len(rows))
	for i, r := range rows {
		out[i] = auth.PoolSession{
			ID: r.ID, UserAgent: r.UserAgent, IP: r.Ip, CreatedAt: r.CreatedAt.Time, LastUsedAt: r.LastUsedAt.Time,
			UserID: r.UserID,
			Email:  r.Email,
		}
	}
	return out, nil
}

// CountSessionsByPool implements auth.PoolSessionStore.
func (s *Store) CountSessionsByPool(ctx context.Context, poolID string) (int, error) {
	n, err := s.q.CountSessionsByPool(ctx, poolID)
	if err != nil {
		return 0, fmt.Errorf("postgres: count sessions by pool: %w", err)
	}
	return int(n), nil
}

// RevokeSessionInPool implements auth.PoolSessionStore.
func (s *Store) RevokeSessionInPool(ctx context.Context, poolID, sessionID string) (string, error) {
	userID, err := s.q.RevokeSessionInPool(ctx, adb.RevokeSessionInPoolParams{ID: sessionID, PoolID: poolID})
	if err != nil {
		return "", postgres.MapNoRows(err, auth.ErrNotFound, "postgres: revoke session in pool")
	}
	return userID, nil
}

// RevokeSessionsByPool implements auth.PoolSessionStore.
func (s *Store) RevokeSessionsByPool(ctx context.Context, poolID string) ([]string, error) {
	users, err := s.q.RevokeSessionsByPool(ctx, poolID)
	if err != nil {
		return nil, fmt.Errorf("postgres: revoke sessions by pool: %w", err)
	}
	return users, nil
}
