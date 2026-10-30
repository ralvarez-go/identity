package memory

import (
	"context"
	"slices"

	"github.com/ralvarezdev/identity/v2/org"
)

var (
	_ org.PoolSuspender       = (*Store)(nil)
	_ org.TenantPoolSuspender = (*Store)(nil)
	_ org.TenantPoolResumer   = (*Store)(nil)
)

// SuspendPool implements org.PoolSuspender with the Postgres store's rules: suspending
// again replaces the reason and keeps the first time.
func (s *Store) SuspendPool(_ context.Context, id, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return org.ErrPoolNotFound
	}
	if cur.pool.SuspendedAt == nil {
		at := s.now()
		cur.pool.SuspendedAt = &at
	}
	cur.pool.SuspendedReason = reason
	s.pools[id] = cur

	return nil
}

// SuspendPoolsByTenant implements org.TenantPoolSuspender with the Postgres store's rules, under
// one lock for the whole tenant.
func (s *Store) SuspendPoolsByTenant(_ context.Context, tenantID, reason string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ids := make([]string, 0)
	for id, cur := range s.pools {
		if cur.deleted || cur.pool.TenantID != tenantID {
			continue
		}
		if cur.pool.SuspendedAt == nil {
			at := s.now()
			cur.pool.SuspendedAt = &at
		}
		cur.pool.SuspendedReason = reason
		s.pools[id] = cur
		ids = append(ids, id)
	}
	slices.Sort(ids)

	return ids, nil
}

// ResumePoolsByTenant implements org.TenantPoolResumer under one lock for the whole tenant.
func (s *Store) ResumePoolsByTenant(_ context.Context, tenantID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ids := make([]string, 0)
	for id, cur := range s.pools {
		if cur.deleted || cur.pool.TenantID != tenantID {
			continue
		}
		cur.pool.SuspendedAt, cur.pool.SuspendedReason = nil, ""
		s.pools[id] = cur
		ids = append(ids, id)
	}
	slices.Sort(ids)

	return ids, nil
}

// ResumePool implements org.PoolSuspender.
func (s *Store) ResumePool(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return org.ErrPoolNotFound
	}
	cur.pool.SuspendedAt, cur.pool.SuspendedReason = nil, ""
	s.pools[id] = cur

	return nil
}
