package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// SaveRefreshToken implements auth.RefreshTokenStore. Like the Postgres insert
// it stores no last-used time: that is stamped when a rotation issues the
// token, and readers fall back to the creation time.
func (s *Store) SaveRefreshToken(ctx context.Context, t auth.RefreshToken) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.refresh[t.Hash]; ok {
		return fmt.Errorf("memory: save refresh token: %w", errDuplicateHash)
	}
	for _, cur := range s.refresh {
		if cur.ID == t.ID {
			return fmt.Errorf("memory: save refresh token: %w", errDuplicateID)
		}
	}
	t.PoolID = scope.Pool(ctx)
	if t.AppID == "" {
		t.AppID = scope.ApplicationID(ctx)
	}
	s.refresh[t.Hash] = t

	return nil
}

// RevokeRefreshToken implements auth.RefreshTokenStore.
func (s *Store) RevokeRefreshToken(ctx context.Context, id string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.revokeByID(id, scope.Pool(ctx))

	return nil
}

// RevokeAllRefreshTokens implements auth.RefreshTokenStore.
func (s *Store) RevokeAllRefreshTokens(ctx context.Context, userID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for hash, t := range s.refresh {
		if t.PoolID != scope.Pool(ctx) || t.UserID != userID || t.RevokedAt != nil {
			continue
		}
		now := time.Now()
		t.RevokedAt = &now
		s.refresh[hash] = t
	}

	return nil
}

// FindRefreshTokenByHash implements auth.RefreshTokenStore. It returns the
// token regardless of revocation, with Rotated set when a successor was issued
// from it, and SessionStartedAt defaulted to CreatedAt as the SQL's COALESCE
// does.
func (s *Store) FindRefreshTokenByHash(ctx context.Context, hash string) (auth.RefreshToken, error) {
	if err := s.guard(ctx); err != nil {
		return auth.RefreshToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	t, ok := s.refresh[hash]
	app := applicationOn(ctx)
	if !ok || t.PoolID != scope.Pool(ctx) || !accepts(t.AppID, t.Shared, app) {
		return auth.RefreshToken{}, auth.ErrNotFound
	}
	t.Rotated = s.hasChild(t.ID)
	if t.SessionStartedAt.IsZero() {
		t.SessionStartedAt = t.CreatedAt
	}

	return t, nil
}

// ListSessionsByUser implements auth.RefreshTokenStore: the live, unexpired
// sessions of userID, newest first.
func (s *Store) ListSessionsByUser(ctx context.Context, userID string) ([]auth.Session, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	app := applicationOn(ctx)
	out := make([]auth.Session, 0, len(s.refresh))
	for hash, t := range s.refresh {
		if t.UserID != userID || t.RevokedAt != nil || !t.ExpiresAt.After(now) ||
			t.PoolID != scope.Pool(ctx) || !accepts(t.AppID, t.Shared, app) {
			continue
		}
		out = append(out, auth.Session{
			ID:         t.ID,
			UserAgent:  t.UserAgent,
			IP:         t.IP,
			CreatedAt:  t.CreatedAt,
			LastUsedAt: s.usedAt(hash, t),
		})
	}
	slices.SortFunc(out, func(a, b auth.Session) int {
		return cmp.Or(
			b.CreatedAt.Compare(a.CreatedAt),
			cmp.Compare(b.ID, a.ID),
		)
	})

	return out, nil
}

// RotateRefreshToken implements auth.RefreshTokenStore: it revokes the token
// whose hash is oldHash and stores newToken in one step. A missing or already
// revoked old token reports ErrTokenReuse and stores nothing, exactly as the
// rotation CTE inserts no row.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash string, newToken auth.RefreshToken) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	old, ok := s.refresh[oldHash]
	app := applicationOn(ctx)
	if !ok || old.RevokedAt != nil || old.PoolID != scope.Pool(ctx) || !accepts(old.AppID, old.Shared, app) {
		return auth.ErrTokenReuse
	}
	newToken.PoolID = scope.Pool(ctx)
	if newToken.AppID == "" {
		newToken.AppID = app
	}
	now := time.Now()
	old.RevokedAt = &now
	s.refresh[oldHash] = old

	s.refresh[newToken.Hash] = newToken
	s.lastUsed[newToken.Hash] = now

	return nil
}

// hasChild reports whether a successor was issued from the token id. Callers
// hold the lock.
func (s *Store) hasChild(id string) bool {
	for _, t := range s.refresh {
		if t.RotatedFromID != nil && *t.RotatedFromID == id {
			return true
		}
	}

	return false
}

// revokeByID stamps the token id revoked unless it already was. Callers hold
// the lock; an unknown id is a no-op, as the SQL update matching no row is.
func (s *Store) revokeByID(id, pool string) {
	for hash, t := range s.refresh {
		if t.ID != id || t.PoolID != pool || t.RevokedAt != nil {
			continue
		}
		now := time.Now()
		t.RevokedAt = &now
		s.refresh[hash] = t

		return
	}
}

// usedAt returns the last-used time of a token, falling back to its creation
// time as the SQL's COALESCE does. Callers hold the lock.
// accepts reports whether a credential issued at appID is accepted at app. An
// empty appID is a row issued before the binding existed (tests and the
// single-pool migration window); Postgres never stores one after 040.
func accepts(appID string, shared bool, app string) bool {
	return app == "" || appID == "" || appID == app || shared
}

// usedAt returns the last-used time of a token, falling back to its creation
// time as the SQL's COALESCE does. Callers hold the lock.
func (s *Store) usedAt(hash string, t auth.RefreshToken) time.Time {
	if at, ok := s.lastUsed[hash]; ok {
		return at
	}

	return t.CreatedAt
}
