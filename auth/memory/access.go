package memory

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// SaveAccessToken implements auth.AccessTokenStore. Like the Postgres insert,
// it rejects a token whose id or hash is already stored.
func (s *Store) SaveAccessToken(_ context.Context, t auth.AccessToken) error {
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
	s.access[t.ID] = accessRecord{token: t}

	return nil
}

// RevokeAccessToken implements auth.AccessTokenStore. Revoking an unknown or
// already-revoked token is a no-op, as the SQL update matching no row is.
func (s *Store) RevokeAccessToken(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.access[id]
	if !ok || rec.revokedAt != nil {
		return nil
	}
	now := time.Now()
	rec.revokedAt = &now
	s.access[id] = rec

	return nil
}

// RevokeAllAccessTokens implements auth.AccessTokenStore.
func (s *Store) RevokeAllAccessTokens(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, rec := range s.access {
		if rec.token.UserID != userID || rec.revokedAt != nil {
			continue
		}
		now := time.Now()
		rec.revokedAt = &now
		s.access[id] = rec
	}

	return nil
}

// IsAccessTokenActive implements auth.AccessTokenStore: the token must exist,
// not be revoked and not have expired.
func (s *Store) IsAccessTokenActive(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.access[id]

	return ok && rec.revokedAt == nil && rec.token.ExpiresAt.After(time.Now()), nil
}

// FindAccessTokenOwner implements auth.AccessTokenOwnerFinder, the optional
// extension Logout scopes a token id by pool with.
func (s *Store) FindAccessTokenOwner(_ context.Context, id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.access[id]
	if !ok {
		return "", auth.ErrNotFound
	}

	return rec.token.UserID, nil
}
