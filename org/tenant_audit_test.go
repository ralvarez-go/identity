package org_test

import (
	"context"
	"maps"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

// auditRepo is a tenant repository whose writer assigns derived pool ids, so a lifecycle call can
// be driven without a database.
type auditRepo struct {
	org.Repository

	tenants map[string]org.Tenant
}

// auditEvent is one call the service made to the auditor.
type auditEvent struct {
	detail map[string]any
	action string
	poolID string
}

// recordingAuditor records every event it receives.
type recordingAuditor struct {
	events []auditEvent
	mu     sync.Mutex
}

func (a *recordingAuditor) AuditPool(_ context.Context, action, poolID string, detail map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	copied := make(map[string]any, len(detail))
	maps.Copy(copied, detail)
	a.events = append(a.events, auditEvent{action: action, poolID: poolID, detail: copied})
}

func (a *recordingAuditor) poolsFor(action string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var pools []string
	for _, event := range a.events {
		if event.action == action {
			pools = append(pools, event.poolID)
		}
	}

	return pools
}

func newAuditRepo() *auditRepo {
	return &auditRepo{tenants: map[string]org.Tenant{
		org.RootTenantID:    {ID: org.RootTenantID, Code: "root", Name: "Root", AdminPoolID: "root-pool"},
		org.DefaultTenantID: {ID: org.DefaultTenantID, Code: "default", Name: "Default", AdminPoolID: "default-pool"},
	}}
}

func (r *auditRepo) GetTenant(_ context.Context, id string) (org.Tenant, error) {
	tenant, ok := r.tenants[id]
	if !ok {
		return org.Tenant{}, org.ErrTenantNotFound
	}

	return tenant, nil
}

func (r *auditRepo) GetTenantByCode(_ context.Context, code string) (org.Tenant, error) {
	for _, tenant := range r.tenants {
		if tenant.Code == code {
			return tenant, nil
		}
	}

	return org.Tenant{}, org.ErrTenantNotFound
}

func (r *auditRepo) ListTenants(_ context.Context, page org.Page) ([]org.Tenant, error) {
	var out []org.Tenant
	for _, tenant := range r.tenants {
		if page.After == "" || tenant.ID > page.After {
			out = append(out, tenant)
		}
	}

	return out, nil
}

func (r *auditRepo) ListPoolsByTenant(_ context.Context, _ string, _ org.Page) ([]org.Pool, error) {
	return nil, nil
}

func (r *auditRepo) CreateTenant(_ context.Context, tenant org.Tenant) (org.Tenant, error) {
	tenant.AdminPoolID = "admin-" + tenant.Code
	tenant.DefaultPoolID = "default-" + tenant.Code
	r.tenants[tenant.ID] = tenant

	return tenant, nil
}

func (r *auditRepo) DeleteTenant(_ context.Context, id, _ string) error {
	delete(r.tenants, id)

	return nil
}

func (r *auditRepo) SetTenantQuotas(_ context.Context, id string, maxPools, maxApplications int) error {
	tenant, ok := r.tenants[id]
	if !ok {
		return org.ErrTenantNotFound
	}
	tenant.MaxPools, tenant.MaxApplications = maxPools, maxApplications
	r.tenants[id] = tenant

	return nil
}

func (r *auditRepo) RenameTenant(_ context.Context, id, name string) error {
	tenant, ok := r.tenants[id]
	if !ok {
		return org.ErrTenantNotFound
	}
	tenant.Name = name
	r.tenants[id] = tenant

	return nil
}

// auditService wires the tenant use cases over auditRepo with a recording auditor.
func auditService() (*org.Service, *recordingAuditor) {
	auditor := &recordingAuditor{}

	return org.NewService(newAuditRepo(), org.WithAuditor(auditor)), auditor
}

// A platform action lands in the root tenant's pool and in the target tenant's admin pool (ADR
// 0009, decision 10).
func TestTenantAudit_createWritesBothPools(t *testing.T) {
	t.Parallel()

	svc, auditor := auditService()
	tenant, err := svc.CreateTenant(t.Context(), org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)

	require.Equal(t, []string{"root-pool", "admin-acme"}, auditor.poolsFor("tenant.create"))
	event := auditor.events[0]
	require.Equal(t, tenant.ID, event.detail["tenant_id"])
	require.Equal(t, "acme", event.detail["code"])
}

func TestTenantAudit_deleteWritesBothPools(t *testing.T) {
	t.Parallel()

	svc, auditor := auditService()
	tenant, err := svc.CreateTenant(t.Context(), org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)

	require.NoError(t, svc.DeleteTenant(t.Context(), tenant.ID, ""))
	require.Equal(t, []string{"root-pool", "admin-acme"}, auditor.poolsFor("tenant.delete"))
}

func TestTenantAudit_quotaCarriesTheCeilings(t *testing.T) {
	t.Parallel()

	svc, auditor := auditService()
	tenant, err := svc.CreateTenant(t.Context(), org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)

	require.NoError(t, svc.SetTenantQuotas(t.Context(), tenant.ID, 7, 9))
	require.Equal(t, []string{"root-pool", "admin-acme"}, auditor.poolsFor("tenant.quota"))
	for _, event := range auditor.events {
		if event.action != "tenant.quota" {
			continue
		}
		require.Equal(t, 7, event.detail["max_pools"])
		require.Equal(t, 9, event.detail["max_applications"])
	}
}

// An action on the root tenant itself is written once, not twice.
func TestTenantAudit_rootTenantIsNotWrittenTwice(t *testing.T) {
	t.Parallel()

	repo := newAuditRepo()
	auditor := &recordingAuditor{}
	svc := org.NewService(repo, org.WithAuditor(auditor))

	require.NoError(t, svc.SetTenantQuotas(t.Context(), org.RootTenantID, 5, 5))
	require.Equal(t, []string{"root-pool"}, auditor.poolsFor("tenant.quota"))
}

// Without an auditor the lifecycle still works.
func TestTenantAudit_withoutAnAuditor(t *testing.T) {
	t.Parallel()

	svc := org.NewService(newAuditRepo())
	tenant, err := svc.CreateTenant(t.Context(), org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)
	require.NoError(t, svc.DeleteTenant(t.Context(), tenant.ID, ""))
}

// A tenant renaming itself writes only in its own admin pool; the platform's rename lands in both,
// like the rest of the tenant lifecycle (ADR 0009, decision 10).
func TestTenantAudit_aSelfRenameStaysInTheTenantsPool(t *testing.T) {
	t.Parallel()

	svc, auditor := auditService()
	ctx := context.Background()
	tenant, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)

	require.NoError(t, svc.RenameTenant(scope.WithTenant(ctx, tenant.ID), tenant.ID, "Acme Inc"))
	require.Equal(t, []string{"admin-acme"}, auditor.poolsFor("tenant.update"))

	require.NoError(t, svc.RenameTenant(ctx, tenant.ID, "Acme SA"))
	require.Equal(t, []string{"admin-acme", "root-pool", "admin-acme"}, auditor.poolsFor("tenant.update"))
}
