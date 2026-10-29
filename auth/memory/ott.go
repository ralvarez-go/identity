package memory

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// SaveOTT implements auth.OTTStore. Like the Postgres insert, it rejects a
// hash already stored, whatever its kind.
func (s *Store) SaveOTT(ctx context.Context, t auth.OneTimeToken) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.otts[t.Hash]; ok {
		return fmt.Errorf("memory: save OTT: %w", errDuplicateHash)
	}
	t.PoolID = scope.Pool(ctx)
	if t.AppID == "" {
		t.AppID = scope.ApplicationID(ctx)
	}
	s.otts[t.Hash] = t

	return nil
}

// FindOTTByHash implements auth.OTTStore: the hash and the kind must both
// match, and a used token is still returned so the caller can tell reuse from
// an unknown token.
func (s *Store) FindOTTByHash(ctx context.Context, hash string, kind auth.OTTKind) (auth.OneTimeToken, error) {
	if err := s.guard(ctx); err != nil {
		return auth.OneTimeToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	t, ok := s.otts[hash]
	app := applicationOn(ctx)
	if !ok || t.Kind != kind || t.PoolID != scope.Pool(ctx) || !accepts(t.AppID, t.Shared, app) {
		return auth.OneTimeToken{}, auth.ErrNotFound
	}

	return t, nil
}

// MarkOTTUsed implements auth.OTTStore: only an unused token can be stamped
// used, so two consumers of one token cannot both succeed.
func (s *Store) MarkOTTUsed(ctx context.Context, id string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for hash, t := range s.otts {
		if t.ID != id || t.PoolID != scope.Pool(ctx) {
			continue
		}
		if t.UsedAt != nil {
			return auth.ErrTokenUsed
		}
		now := time.Now()
		t.UsedAt = &now
		s.otts[hash] = t

		return nil
	}

	return auth.ErrTokenUsed
}

// RevokeOTTsByUser implements auth.OTTRevoker: every unused token of userID
// and kind is stamped used.
func (s *Store) RevokeOTTsByUser(ctx context.Context, userID string, kind auth.OTTKind) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for hash, t := range s.otts {
		if t.PoolID != scope.Pool(ctx) || t.UserID != userID || t.Kind != kind || t.UsedAt != nil {
			continue
		}
		t.UsedAt = &now
		s.otts[hash] = t
	}

	return nil
}
