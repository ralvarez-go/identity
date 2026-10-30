package memory

import (
	"cmp"
	"context"
	"slices"

	"github.com/ralvarezdev/identity/v2/org"
)

var _ org.TenantReader = (*Store)(nil)

// GetTenant implements org.TenantReader.
func (s *Store) GetTenant(_ context.Context, id string) (org.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.tenants[id]
	if !ok || cur.deleted {
		return org.Tenant{}, org.ErrTenantNotFound
	}

	return cur.tenant, nil
}

// GetTenantByCode implements org.TenantReader.
func (s *Store) GetTenantByCode(_ context.Context, code string) (org.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.tenants {
		if !cur.deleted && cur.tenant.Code == code {
			return cur.tenant, nil
		}
	}

	return org.Tenant{}, org.ErrTenantNotFound
}

// ListTenants implements org.TenantReader: one keyset page ordered by id.
func (s *Store) ListTenants(_ context.Context, page org.Page) ([]org.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tenants := make([]org.Tenant, 0, len(s.tenants))
	for _, cur := range s.tenants {
		if !cur.deleted {
			tenants = append(tenants, cur.tenant)
		}
	}
	slices.SortFunc(tenants, func(a, b org.Tenant) int { return cmp.Compare(a.ID, b.ID) })

	return pageOf(tenants, page, func(t org.Tenant) string { return t.ID }), nil
}
