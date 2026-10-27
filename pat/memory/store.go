// Package memory implements pat.Repository in process, for tests and for
// consumers that run without Postgres. It mirrors pat/postgres: the raw token
// is never stored, GetByHash reports the same revoked and expired sentinels
// through pat.PersonalAccessToken.Check, and ListByUser is newest first. The
// shared suite in pat/storetest holds both to the same behavior.
package memory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ralvarezdev/identity/v2/pat"
)

// errDuplicateHash mirrors the unique index on personal_access_tokens.token_hash.
var errDuplicateHash = errors.New("pat: token hash already stored")

// Compile-time check: Store offers the whole PAT persistence port.
var _ pat.Repository = (*Store)(nil)

// Store is a concurrency-safe in-memory PAT repository. The zero value is not
// usable; construct it with NewStore.
type Store struct {
	tokens map[string]pat.PersonalAccessToken
	mu     sync.Mutex
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{tokens: map[string]pat.PersonalAccessToken{}}
}

// Insert implements pat.Writer. The creation time is stamped here, as the
// table's default does.
func (s *Store) Insert(_ context.Context, p pat.InsertParams) (pat.PersonalAccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.tokens {
		if cur.TokenHash == p.TokenHash {
			return pat.PersonalAccessToken{}, fmt.Errorf("memory: insert pat: %w", errDuplicateHash)
		}
	}
	rec := pat.PersonalAccessToken{
		ID:          p.ID,
		UserID:      p.UserID,
		Name:        p.Name,
		TokenHash:   p.TokenHash,
		TokenPrefix: p.TokenPrefix,
		ExpiresAt:   cloneTime(p.ExpiresAt),
		CreatedAt:   time.Now(),
	}
	s.tokens[p.ID] = rec

	return clone(rec), nil
}

// GetByHash implements pat.Reader. The revoked and expired checks are the
// domain's, so the rule lives in one place.
func (s *Store) GetByHash(_ context.Context, tokenHash string) (pat.PersonalAccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, rec := range s.tokens {
		if rec.TokenHash != tokenHash {
			continue
		}
		if err := rec.Check(time.Now()); err != nil {
			return pat.PersonalAccessToken{}, err //nolint:wrapcheck // domain sentinel, callers match it with errors.Is
		}

		return clone(rec), nil
	}

	return pat.PersonalAccessToken{}, pat.ErrNotFound
}

// ListByUser implements pat.Reader: the user's non-revoked PATs, newest first.
func (s *Store) ListByUser(_ context.Context, userID string) ([]pat.PersonalAccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]pat.PersonalAccessToken, 0, len(s.tokens))
	for _, rec := range s.tokens {
		if rec.UserID == userID && rec.RevokedAt == nil {
			out = append(out, clone(rec))
		}
	}
	slices.SortFunc(out, func(a, b pat.PersonalAccessToken) int {
		return cmp.Or(
			b.CreatedAt.Compare(a.CreatedAt),
			cmp.Compare(b.ID, a.ID),
		)
	})

	return out, nil
}

// Revoke implements pat.Writer, scoped to the owner. A foreign, unknown or
// already-revoked token reports ErrNotFound.
func (s *Store) Revoke(_ context.Context, id, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.tokens[id]
	if !ok || rec.UserID != userID || rec.RevokedAt != nil {
		return pat.ErrNotFound
	}
	now := time.Now()
	rec.RevokedAt = &now
	s.tokens[id] = rec

	return nil
}

// RevokeAllForUser implements pat.Writer. It is idempotent.
func (s *Store) RevokeAllForUser(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.tokens {
		if rec.UserID != userID || rec.RevokedAt != nil {
			continue
		}
		rec.RevokedAt = &now
		s.tokens[id] = rec
	}

	return nil
}

// TouchLastUsed implements pat.LastUsedRecorder. An unknown id is a no-op, as
// an update matching no row is.
func (s *Store) TouchLastUsed(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.tokens[id]
	if !ok {
		return nil
	}
	now := time.Now()
	rec.LastUsedAt = &now
	s.tokens[id] = rec

	return nil
}

// clone copies the pointer fields so callers cannot mutate stored state.
func clone(p pat.PersonalAccessToken) pat.PersonalAccessToken {
	p.ExpiresAt = cloneTime(p.ExpiresAt)
	if p.RevokedAt != nil {
		at := *p.RevokedAt
		p.RevokedAt = &at
	}
	if p.LastUsedAt != nil {
		at := *p.LastUsedAt
		p.LastUsedAt = &at
	}

	return p
}

// cloneTime copies an optional time.
func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	at := *t

	return &at
}
