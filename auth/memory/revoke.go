package memory

import (
	"context"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// Store implements the bulk revocation tenancy.CredentialRevoker calls when a
// pool setting narrows or a membership ends. It holds access, refresh and
// one-time tokens; the trusted devices are a separate store and implement the
// same interface.
var _ auth.CredentialRevoker = (*Store)(nil)
var _ auth.PoolCredentialRevoker = (*Store)(nil)

// RevokeSharedByPool implements auth.CredentialRevoker for the token tables.
func (s *Store) RevokeSharedByPool(ctx context.Context, poolID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.access {
		if rec.pool != poolID || !rec.token.Shared || rec.revokedAt != nil {
			continue
		}
		rec.revokedAt = &now
		s.access[id] = rec
	}
	for hash, t := range s.refresh {
		if t.PoolID != poolID || !t.Shared || t.RevokedAt != nil {
			continue
		}
		t.RevokedAt = &now
		s.refresh[hash] = t
	}
	for hash, t := range s.otts {
		if t.PoolID != poolID || !t.Shared || t.UsedAt != nil {
			continue
		}
		t.UsedAt = &now
		s.otts[hash] = t
	}

	return nil
}

// RevokeUserApplication implements auth.CredentialRevoker for the token
// tables. The memory adapter cannot read the pool's session scope or the
// application's isolated flag, so it revokes every shared credential too: a
// superset of what the application accepts, which is safe and keeps a later
// widening from bringing them back.
func (s *Store) RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.access {
		if rec.pool != poolID || rec.token.UserID != userID || rec.revokedAt != nil ||
			(rec.token.AppID != appID && !rec.token.Shared) {
			continue
		}
		rec.revokedAt = &now
		s.access[id] = rec
	}
	for hash, t := range s.refresh {
		if t.PoolID != poolID || t.UserID != userID || t.RevokedAt != nil ||
			(t.AppID != appID && !t.Shared) {
			continue
		}
		t.RevokedAt = &now
		s.refresh[hash] = t
	}
	for hash, t := range s.otts {
		if t.PoolID != poolID || t.UserID != userID || t.UsedAt != nil ||
			(t.AppID != appID && !t.Shared) {
			continue
		}
		t.UsedAt = &now
		s.otts[hash] = t
	}

	return nil
}

// RevokeAllByPool implements auth.PoolCredentialRevoker for the token tables.
func (s *Store) RevokeAllByPool(ctx context.Context, poolID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.access {
		if rec.pool != poolID || rec.revokedAt != nil {
			continue
		}
		rec.revokedAt = &now
		s.access[id] = rec
	}
	for hash, t := range s.refresh {
		if t.PoolID != poolID || t.RevokedAt != nil {
			continue
		}
		t.RevokedAt = &now
		s.refresh[hash] = t
	}
	for hash, t := range s.otts {
		if t.PoolID != poolID || t.UsedAt != nil {
			continue
		}
		t.UsedAt = &now
		s.otts[hash] = t
	}

	return nil
}
