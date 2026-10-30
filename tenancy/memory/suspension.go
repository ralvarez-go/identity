package memory

import (
	"context"

	"github.com/ralvarezdev/identity/v2/tenancy"
)

var _ tenancy.PoolSuspender = (*Store)(nil)

// SuspendPool implements tenancy.PoolSuspender with the Postgres store's rules: suspending
// again replaces the reason and keeps the first time.
func (s *Store) SuspendPool(_ context.Context, id, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return tenancy.ErrPoolNotFound
	}
	if cur.pool.SuspendedAt == nil {
		at := s.now()
		cur.pool.SuspendedAt = &at
	}
	cur.pool.SuspendedReason = reason
	s.pools[id] = cur

	return nil
}

// ResumePool implements tenancy.PoolSuspender.
func (s *Store) ResumePool(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return tenancy.ErrPoolNotFound
	}
	cur.pool.SuspendedAt, cur.pool.SuspendedReason = nil, ""
	s.pools[id] = cur

	return nil
}
