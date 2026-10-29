package memory

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// SaveAccessToken implements auth.AccessTokenStore. Like the Postgres insert,
// it rejects a token whose id or hash is already stored.
func (s *Store) SaveAccessToken(ctx context.Context, t auth.AccessToken) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.access[t.ID]; ok {
		return fmt.Errorf("memory: save access token: %w", errDuplicateID)
	}
	for _, rec := range s.access {
		if rec.token.Hash == t.Hash {
			return fmt.Errorf("memory: save access token: %w", errDuplicateHash)
		}
	}
	t.PoolID = scope.Pool(ctx)
	if t.AppID == "" {
		t.AppID = scope.ApplicationID(ctx)
	}
	s.access[t.ID] = accessRecord{token: t, pool: scope.Pool(ctx)}

	return nil
}

// RevokeAccessToken implements auth.AccessTokenStore. Revoking an unknown or
// already-revoked token is a no-op, as the SQL update matching no row is.
func (s *Store) RevokeAccessToken(ctx context.Context, id string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.access[id]
	if !ok || rec.pool != scope.Pool(ctx) || rec.revokedAt != nil {
		return nil
	}
	now := time.Now()
	rec.revokedAt = &now
	s.access[id] = rec

	return nil
}

// RevokeAllAccessTokens implements auth.AccessTokenStore.
func (s *Store) RevokeAllAccessTokens(ctx context.Context, userID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, rec := range s.access {
		if rec.pool != scope.Pool(ctx) || rec.token.UserID != userID || rec.revokedAt != nil {
			continue
		}
		now := time.Now()
		rec.revokedAt = &now
		s.access[id] = rec
	}

	return nil
}

// IsAccessTokenActive implements auth.AccessTokenStore: the token must exist,
// not be revoked, not have expired, and belong to the pool on the context. The
// pool filter is the Go half of the isolation: with the policies off, a token
// of another pool is still not active here.
func (s *Store) IsAccessTokenActive(ctx context.Context, id string) (bool, error) {
	if err := s.guard(ctx); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.access[id]
	app := scope.ApplicationID(ctx)

	return ok && rec.pool == scope.Pool(ctx) &&
		(rec.token.AppID == "" || rec.token.AppID == app || rec.token.Shared) &&
		rec.revokedAt == nil && rec.token.ExpiresAt.After(time.Now()), nil
}

// FindAccessTokenOwner implements auth.AccessTokenOwnerFinder, the optional
// extension Logout scopes a token id by pool with.
func (s *Store) FindAccessTokenOwner(ctx context.Context, id string) (string, error) {
	if err := s.guard(ctx); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.access[id]
	if !ok || rec.pool != scope.Pool(ctx) {
		return "", auth.ErrNotFound
	}

	return rec.token.UserID, nil
}

// IsAccessTokenShared implements auth.AccessTokenSharedFinder.
func (s *Store) IsAccessTokenShared(ctx context.Context, id string) (bool, error) {
	if err := s.guard(ctx); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.access[id]
	if !ok || rec.pool != scope.Pool(ctx) {
		return false, nil
	}

	return rec.token.Shared, nil
}
