package memory

import (
	"cmp"
	"context"
	"slices"
	"uuid"

	"github.com/ralvarezdev/identity/v2/org"
)

var (
	_ org.TenantReader     = (*Store)(nil)
	_ org.TenantPoolReader = (*Store)(nil)
	_ org.TenantWriter     = (*Store)(nil)
	_ org.TenantPoolNamer  = (*Store)(nil)
)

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

// ListPoolsByTenant implements org.TenantReader: one keyset page of a tenant's live pools.
func (s *Store) ListPoolsByTenant(
	_ context.Context, tenantID string, page org.Page,
) ([]org.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pools := make([]org.Pool, 0, len(s.pools))
	for _, cur := range s.pools {
		if !cur.deleted && cur.pool.TenantID == tenantID {
			pools = append(pools, cur.pool)
		}
	}
	slices.SortFunc(pools, func(a, b org.Pool) int { return cmp.Compare(a.ID, b.ID) })

	return pageOf(pools, page, func(p org.Pool) string { return p.ID }), nil
}

// CreateTenant implements org.TenantWriter: the tenant, its two pools and its console application
// are written together, after every uniqueness check passes.
func (s *Store) CreateTenant(_ context.Context, tenant org.Tenant) (org.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.tenants {
		if !cur.deleted && cur.tenant.Code == tenant.Code {
			return org.Tenant{}, org.ErrTenantCodeTaken
		}
	}
	adminCode, defCode := org.TenantAdminPoolCode(tenant.Code), org.TenantDefaultPoolCode(tenant.Code)
	for _, code := range []string{adminCode, defCode} {
		for _, cur := range s.pools {
			if !cur.deleted && cur.pool.Code == code {
				return org.Tenant{}, org.ErrPoolCodeTaken
			}
		}
	}
	consoleCode := org.TenantConsoleCode(tenant.Code)
	for _, cur := range s.apps {
		if !cur.deleted && cur.app.Code == consoleCode {
			return org.Tenant{}, org.ErrApplicationCodeTaken
		}
	}

	now := s.now()
	adminID, defaultID := uuid.NewV7().String(), uuid.NewV7().String()
	tenant.CreatedAt, tenant.AdminPoolID, tenant.DefaultPoolID = now, adminID, defaultID
	s.tenants[tenant.ID] = tenantRecord{tenant: tenant}
	s.pools[adminID] = poolRecord{pool: org.Pool{
		ID: adminID, Code: adminCode, Name: tenant.Name + " (admin)", TenantID: tenant.ID, CreatedAt: now,
	}}
	s.pools[defaultID] = poolRecord{pool: org.Pool{
		ID: defaultID, Code: defCode, Name: tenant.Name + " (default)", TenantID: tenant.ID, CreatedAt: now,
	}}
	s.settings[adminID], s.settings[defaultID] = defaultPoolSettings(), defaultPoolSettings()
	consoleID := uuid.NewV7().String()
	s.apps[consoleID] = appRecord{app: org.Application{
		ID: consoleID, Code: consoleCode, Name: tenant.Name + " console", PoolID: adminID, CreatedAt: now,
	}}

	return tenant, nil
}

// DeleteTenant implements org.TenantWriter. As with DeletePool, users are not modeled here, so the
// in-memory store cannot refuse for them; the Postgres adapter counts both.
func (s *Store) DeleteTenant(_ context.Context, id, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.tenants[id]
	if !ok || cur.deleted {
		return org.ErrTenantNotFound
	}
	if id == org.RootTenantID {
		return org.ErrRootTenantProtected
	}
	tenant := cur.tenant
	for _, pool := range s.pools {
		if !pool.deleted && pool.pool.TenantID == id &&
			pool.pool.ID != tenant.AdminPoolID && pool.pool.ID != tenant.DefaultPoolID {
			return org.ErrTenantInUse
		}
	}
	consoleCode := org.TenantConsoleCode(tenant.Code)
	consoleKey := ""
	for key, app := range s.apps {
		if app.deleted || (app.app.PoolID != tenant.AdminPoolID && app.app.PoolID != tenant.DefaultPoolID) {
			continue
		}
		if app.app.Code == consoleCode && app.app.PoolID == tenant.AdminPoolID {
			consoleKey = key
			continue
		}

		return org.ErrTenantInUse
	}

	if consoleKey != "" {
		console := s.apps[consoleKey]
		console.deleted = true
		s.apps[consoleKey] = console
	}
	for _, poolID := range []string{tenant.AdminPoolID, tenant.DefaultPoolID} {
		if pool, exists := s.pools[poolID]; exists && !pool.deleted {
			pool.deleted = true
			s.pools[poolID] = pool
		}
	}
	cur.deleted = true
	s.tenants[id] = cur

	return nil
}

// SetTenantQuotas implements org.TenantWriter.
func (s *Store) SetTenantQuotas(_ context.Context, id string, maxPools, maxApplications int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.tenants[id]
	if !ok || cur.deleted {
		return org.ErrTenantNotFound
	}
	cur.tenant.MaxPools, cur.tenant.MaxApplications = maxPools, maxApplications
	s.tenants[id] = cur

	return nil
}

// RenameTenant implements org.TenantRenamer.
func (s *Store) RenameTenant(_ context.Context, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.tenants[id]
	if !ok || cur.deleted {
		return org.ErrTenantNotFound
	}
	cur.tenant.Name = name
	s.tenants[id] = cur

	return nil
}

// NameTenantPools implements org.TenantPoolNamer: it names the pools of a tenant that has none and
// leaves a tenant that has them alone.
func (s *Store) NameTenantPools(_ context.Context, id, adminPoolID, defaultPoolID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.tenants[id]
	if !ok || cur.deleted {
		return org.ErrTenantNotFound
	}
	if cur.tenant.AdminPoolID != "" || cur.tenant.DefaultPoolID != "" {
		return nil
	}
	for _, poolID := range []string{adminPoolID, defaultPoolID} {
		pool, found := s.pools[poolID]
		if !found || pool.deleted || pool.pool.TenantID != id {
			return org.ErrPoolNotFound
		}
	}
	cur.tenant.AdminPoolID, cur.tenant.DefaultPoolID = adminPoolID, defaultPoolID
	s.tenants[id] = cur

	return nil
}

// defaultPoolSettings is the credential policy of a new pool: application-scoped, nothing shared.
func defaultPoolSettings() org.PoolSettings {
	return org.PoolSettings{SessionScope: org.ScopeApplication, PATScopeMax: org.ScopeApplication}
}
