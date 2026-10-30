package memory

import (
	"context"
	"time"

	"github.com/ralvarezdev/identity/v2/pat"
)

// Store implements the bulk revocation tenancy.CredentialRevoker calls.
var _ pat.CredentialRevoker = (*Store)(nil)
var _ pat.PoolCredentialRevoker = (*Store)(nil)

// RevokeSharedByPool implements pat.CredentialRevoker: every pool-scoped token
// of poolID is revoked.
func (s *Store) RevokeSharedByPool(ctx context.Context, poolID string) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.tokens {
		if s.pools[id] != poolID || !rec.Shared || rec.RevokedAt != nil {
			continue
		}
		rec.RevokedAt = &now
		s.tokens[id] = rec
	}

	return nil
}

// RevokeUserApplication implements pat.CredentialRevoker: the user's tokens of
// poolID issued by appID or shared are revoked. The memory adapter does not
// model the pool's PAT ceiling or the application's isolated flag, so it
// revokes every shared token; Postgres applies the current policy.
func (s *Store) RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.tokens {
		if s.pools[id] != poolID || rec.UserID != userID || rec.RevokedAt != nil ||
			(rec.AppID != appID && !rec.Shared) {
			continue
		}
		rec.RevokedAt = &now
		s.tokens[id] = rec
	}

	return nil
}

// RevokeAllByPool implements pat.PoolCredentialRevoker.
func (s *Store) RevokeAllByPool(ctx context.Context, poolID string) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.tokens {
		if s.pools[id] != poolID || rec.RevokedAt != nil {
			continue
		}
		rec.RevokedAt = &now
		s.tokens[id] = rec
	}

	return nil
}
