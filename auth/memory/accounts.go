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

// SaveAccount implements auth.AccountStore. The pool is the one on the
// context, as the users table does it, and a provider subject is unique
// within it.
func (s *Store) SaveAccount(ctx context.Context, a auth.Account) (auth.Account, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Account{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pool := scope.Pool(ctx)
	if _, ok := s.accounts[a.ID]; ok {
		return auth.Account{}, fmt.Errorf("memory: save account: %w", errDuplicateID)
	}
	for _, cur := range s.accounts {
		if cur.PoolID == pool && cur.Provider == a.Provider && cur.Subject == a.Subject {
			return auth.Account{}, auth.ErrAccountAlreadyLinked
		}
	}
	a.PoolID = pool
	a.CreatedAt = time.Now()
	a.LastUsedAt = nil
	s.accounts[a.ID] = a

	return a, nil
}

// FindAccountBySubject implements auth.AccountStore.
func (s *Store) FindAccountBySubject(ctx context.Context, provider, subject string) (auth.Account, error) {
	if err := s.guard(ctx); err != nil {
		return auth.Account{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pool := scope.Pool(ctx)
	for _, cur := range s.accounts {
		if cur.PoolID == pool && cur.Provider == provider && cur.Subject == subject {
			return cloneAccount(cur), nil
		}
	}

	return auth.Account{}, auth.ErrAccountNotFound
}

// ListAccountsByUser implements auth.AccountStore: the user's accounts in the
// context's pool, ordered by provider and subject.
func (s *Store) ListAccountsByUser(ctx context.Context, userID string) ([]auth.Account, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pool := scope.Pool(ctx)
	out := make([]auth.Account, 0, len(s.accounts))
	for _, cur := range s.accounts {
		if cur.UserID == userID && cur.PoolID == pool {
			out = append(out, cloneAccount(cur))
		}
	}
	slices.SortFunc(out, func(a, b auth.Account) int {
		return cmp.Or(
			cmp.Compare(a.Provider, b.Provider),
			cmp.Compare(a.Subject, b.Subject),
		)
	})

	return out, nil
}

// DeleteAccount implements auth.AccountStore, scoped to the owner and pool.
func (s *Store) DeleteAccount(ctx context.Context, userID, id string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.accounts[id]
	if !ok || cur.UserID != userID || cur.PoolID != scope.Pool(ctx) {
		return auth.ErrAccountNotFound
	}
	delete(s.accounts, id)

	return nil
}

// TouchAccountLastUsed implements auth.AccountStore. An unknown id is a no-op,
// as an update matching no row is.
func (s *Store) TouchAccountLastUsed(ctx context.Context, id string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.accounts[id]
	if !ok || cur.PoolID != scope.Pool(ctx) {
		return nil
	}
	now := time.Now()
	cur.LastUsedAt = &now
	s.accounts[id] = cur

	return nil
}

// cloneAccount copies the optional time so callers cannot mutate stored state.
func cloneAccount(a auth.Account) auth.Account {
	if a.LastUsedAt != nil {
		at := *a.LastUsedAt
		a.LastUsedAt = &at
	}

	return a
}
