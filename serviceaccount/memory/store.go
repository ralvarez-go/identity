// Package memory is an in-memory serviceaccount.Repository for consumers' tests. It
// follows the Postgres adapter's rules (pool scoping, overlap, legacy ids) and runs the
// same conformance suite; it does not check that the application exists.
package memory

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
)

var (
	_ serviceaccount.Repository         = (*Store)(nil)
	_ serviceaccount.OverlapRotator     = (*Store)(nil)
	_ serviceaccount.ApplicationRevoker = (*Store)(nil)
	_ serviceaccount.Prefixer           = (*Store)(nil)
)

// entry is a record and the pool it belongs to.
type entry struct {
	pool string
	rec  serviceaccount.Record
}

// Store is the in-memory repository.
type Store struct {
	byID     map[string]entry
	now      func() time.Time
	mu       sync.Mutex
	required bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context carries no pool.
func WithRequiredPool() Option { return func(s *Store) { s.required = true } }

// NewStore returns an empty Store.
func NewStore(opts ...Option) *Store {
	s := &Store{byID: map[string]entry{}, now: time.Now}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

func (s *Store) pool(ctx context.Context) (string, error) {
	if s.required {
		//nolint:wrapcheck // the sentinel is the contract; callers match it with errors.Is
		return scope.RequirePool(ctx)
	}

	return scope.Pool(ctx), nil
}

// Insert implements serviceaccount.Writer.
func (s *Store) Insert(ctx context.Context, rec serviceaccount.Record) (serviceaccount.Account, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return serviceaccount.Account{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec.CreatedAt = s.now()
	s.byID[rec.ID] = entry{pool: pool, rec: rec}

	return rec.Account, nil
}

// GetByClientID implements serviceaccount.Reader: the current or the legacy id.
func (s *Store) GetByClientID(ctx context.Context, clientID string) (serviceaccount.Record, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return serviceaccount.Record{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, e := range s.byID {
		if e.pool == pool &&
			(e.rec.ClientID == clientID || (e.rec.LegacyClientID != "" && e.rec.LegacyClientID == clientID)) {
			return e.rec, nil
		}
	}

	return serviceaccount.Record{}, serviceaccount.ErrNotFound
}

// List implements serviceaccount.Reader.
func (s *Store) List(ctx context.Context, appID string, page serviceaccount.Page) ([]serviceaccount.Account, error) {
	return s.list(ctx, page, func(e entry) bool { return e.rec.AppID == appID })
}

// ListUnprefixed implements serviceaccount.Prefixer.
func (s *Store) ListUnprefixed(ctx context.Context, page serviceaccount.Page) ([]serviceaccount.Account, error) {
	return s.list(ctx, page, func(e entry) bool { return !strings.Contains(e.rec.ClientID, ".") })
}

// list returns the pool's live accounts that match, as one keyset page by id.
func (s *Store) list(
	ctx context.Context, page serviceaccount.Page, match func(entry) bool,
) ([]serviceaccount.Account, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []serviceaccount.Account
	for _, e := range s.byID {
		if e.pool == pool && e.rec.RevokedAt == nil && match(e) && (page.After == "" || e.rec.ID > page.After) {
			out = append(out, e.rec.Account)
		}
	}
	slices.SortFunc(out, func(a, b serviceaccount.Account) int { return strings.Compare(a.ID, b.ID) })
	if page.Limit > 0 && len(out) > page.Limit {
		out = out[:page.Limit]
	}

	return out, nil
}

// live returns the entry of a live account of the pool, or ErrNotFound. The caller holds mu.
func (s *Store) live(pool, id string) (entry, error) {
	e, ok := s.byID[id]
	if !ok || e.pool != pool || e.rec.RevokedAt != nil {
		return entry{}, serviceaccount.ErrNotFound
	}

	return e, nil
}

// SetSecretHash implements serviceaccount.Writer: a plain rotation cuts the previous secret.
func (s *Store) SetSecretHash(ctx context.Context, id, secretHash string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	e, err := s.live(pool, id)
	if err != nil {
		return err
	}
	e.rec.SecretHash, e.rec.PreviousSecretHash, e.rec.PreviousUntil = secretHash, "", nil
	s.byID[id] = e

	return nil
}

// SetSecretHashKeepPrevious implements serviceaccount.OverlapRotator.
func (s *Store) SetSecretHashKeepPrevious(ctx context.Context, id, newHash string, until time.Time) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	e, err := s.live(pool, id)
	if err != nil {
		return err
	}
	e.rec.PreviousSecretHash, e.rec.PreviousUntil, e.rec.SecretHash = e.rec.SecretHash, &until, newHash
	s.byID[id] = e

	return nil
}

// Revoke implements serviceaccount.Writer.
func (s *Store) Revoke(ctx context.Context, id string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.byID[id]
	if !ok || e.pool != pool {
		return serviceaccount.ErrNotFound
	}
	if e.rec.RevokedAt == nil {
		at := s.now()
		e.rec.RevokedAt = &at
		s.byID[id] = e
	}

	return nil
}

// RevokeApplication implements serviceaccount.ApplicationRevoker.
func (s *Store) RevokeApplication(ctx context.Context, appID string) (int, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	n := 0
	at := s.now()
	for id, e := range s.byID {
		if e.pool == pool && e.rec.AppID == appID && e.rec.RevokedAt == nil {
			e.rec.RevokedAt = &at
			s.byID[id] = e
			n++
		}
	}

	return n, nil
}

// SetClientID implements serviceaccount.Prefixer.
func (s *Store) SetClientID(ctx context.Context, id, oldClientID, newClientID string, legacyUntil time.Time) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	e, err := s.live(pool, id)
	if err != nil {
		return err
	}
	if e.rec.ClientID != oldClientID || e.rec.LegacyClientID != "" || strings.Contains(oldClientID, ".") {
		return serviceaccount.ErrNotFound
	}
	e.rec.LegacyClientID, e.rec.LegacyUntil, e.rec.ClientID = oldClientID, &legacyUntil, newClientID
	s.byID[id] = e

	return nil
}

// TouchLastUsed implements serviceaccount.UsageRecorder.
func (s *Store) TouchLastUsed(ctx context.Context, id string, at time.Time) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if e, ok := s.byID[id]; ok && e.pool == pool {
		e.rec.LastUsedAt = &at
		s.byID[id] = e
	}

	return nil
}
