// Package memory implements pat.Repository in process, for tests and for
// consumers that run without Postgres. It mirrors pat/postgres: the raw token
// is never stored, GetByHash reports the same revoked and expired sentinels
// through pat.PersonalAccessToken.Check, ListByUser is newest first, and every
// call acts in the pool on its context. The shared suite in pat/storetest holds
// both to the same behavior.
package memory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"go.ralvarez.dev/identity/v3/pat"
	"go.ralvarez.dev/identity/v3/scope"
)

// errDuplicateHash mirrors the unique index on personal_access_tokens.token_hash.
var errDuplicateHash = errors.New("pat: token hash already stored")

// Compile-time check: Store offers the whole PAT persistence port.
var _ pat.Repository = (*Store)(nil)

// Store is a concurrency-safe in-memory PAT repository. The zero value is not
// usable; construct it with NewStore.
type Store struct {
	tokens   map[string]pat.PersonalAccessToken
	pools    map[string]string
	mu       sync.Mutex
	required bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, instead of acting in scope.DefaultPoolID, as the Postgres
// store's option of the same name does.
func WithRequiredPool() Option { return func(s *Store) { s.required = true } }

// NewStore returns an empty Store.
func NewStore(opts ...Option) *Store {
	s := &Store{
		tokens: map[string]pat.PersonalAccessToken{},
		pools:  map[string]string{},
	}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// applicationOn returns the application the call acts for, or "" when the
// context carries none (any application of the pool).
func applicationOn(ctx context.Context) string {
	if scope.HasApplication(ctx) {
		return scope.ApplicationID(ctx)
	}

	return ""
}

// pool returns the pool the call acts in: the one on its context, or the default
// one when there is none and the store does not require it.
func (s *Store) pool(ctx context.Context) (string, error) {
	if s.required {
		//nolint:wrapcheck // the sentinel is the contract; callers match it with errors.Is
		return scope.RequirePool(ctx)
	}

	return scope.Pool(ctx), nil
}

// Insert implements pat.Writer. The creation time is stamped here, as the
// table's default does.
func (s *Store) Insert(ctx context.Context, p pat.InsertParams) (pat.PersonalAccessToken, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return pat.PersonalAccessToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.tokens {
		if cur.TokenHash == p.TokenHash {
			return pat.PersonalAccessToken{}, fmt.Errorf("memory: insert pat: %w", errDuplicateHash)
		}
	}
	appID := p.AppID
	if appID == "" {
		appID = scope.ApplicationID(ctx)
	}
	rec := pat.PersonalAccessToken{
		ID:          p.ID,
		UserID:      p.UserID,
		PoolID:      pool,
		AppID:       appID,
		Name:        p.Name,
		TokenHash:   p.TokenHash,
		TokenPrefix: p.TokenPrefix,
		ExpiresAt:   cloneTime(p.ExpiresAt),
		CreatedAt:   time.Now(),
		Permissions: slices.Clone(p.Permissions),
		RateLimit:   p.RateLimit,
		Shared:      p.Scope == pat.ScopePool,
	}
	s.tokens[p.ID] = rec
	s.pools[p.ID] = pool

	return clone(rec), nil
}

// GetByHash implements pat.Reader. The revoked and expired checks are the
// domain's, so the rule lives in one place.
func (s *Store) GetByHash(ctx context.Context, tokenHash string) (pat.PersonalAccessToken, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return pat.PersonalAccessToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app := applicationOn(ctx)
	for _, rec := range s.tokens {
		if rec.TokenHash != tokenHash || s.pools[rec.ID] != pool ||
			(rec.AppID != "" && app != "" && rec.AppID != app && !rec.Shared) {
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
func (s *Store) ListByUser(ctx context.Context, userID string) ([]pat.PersonalAccessToken, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	app := applicationOn(ctx)
	out := make([]pat.PersonalAccessToken, 0, len(s.tokens))
	for _, rec := range s.tokens {
		if rec.UserID != userID || rec.RevokedAt != nil || s.pools[rec.ID] != pool ||
			(rec.AppID != "" && app != "" && rec.AppID != app && !rec.Shared) {
			continue
		}
		out = append(out, clone(rec))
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
func (s *Store) Revoke(ctx context.Context, id, userID string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.tokens[id]
	app := applicationOn(ctx)
	if !ok || rec.UserID != userID || rec.RevokedAt != nil || s.pools[id] != pool ||
		(rec.AppID != "" && app != "" && rec.AppID != app && !rec.Shared) {
		return pat.ErrNotFound
	}
	now := time.Now()
	rec.RevokedAt = &now
	s.tokens[id] = rec

	return nil
}

// RevokeAllForUser implements pat.Writer. It is idempotent.
func (s *Store) RevokeAllForUser(ctx context.Context, userID string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for id, rec := range s.tokens {
		if rec.UserID != userID || rec.RevokedAt != nil || s.pools[id] != pool {
			continue
		}
		rec.RevokedAt = &now
		s.tokens[id] = rec
	}

	return nil
}

// TouchLastUsed implements pat.LastUsedRecorder. An unknown id is a no-op, as
// an update matching no row is; a token of another pool is unknown.
func (s *Store) TouchLastUsed(ctx context.Context, id string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.tokens[id]
	if !ok || s.pools[id] != pool {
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
	p.Permissions = slices.Clone(p.Permissions)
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
