package org

import (
	"context"
	"maps"
	"slices"

	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// auditTenantCreate, auditTenantDelete, auditTenantSuspend, auditTenantResume,
	// auditTenantQuota and auditTenantUpdate are the tenant actions ADR 0009 records.
	auditTenantCreate  = "tenant.create"
	auditTenantDelete  = "tenant.delete"
	auditTenantSuspend = "tenant.suspend"
	auditTenantResume  = "tenant.resume"
	auditTenantQuota   = "tenant.quota"
	auditTenantUpdate  = "tenant.update"

	// detailTenantID, detailTenantCode, detailMaxPools, detailMaxApplications and detailName are
	// the keys of a tenant event's detail.
	detailTenantID        = "tenant_id"
	detailTenantCode      = "code"
	detailMaxPools        = "max_pools"
	detailMaxApplications = "max_applications"
	detailName            = "name"
)

// auditTenant records a platform action in two places (ADR 0009, decision 10): the root tenant's
// admin pool, so the operator's own trail holds it, and the target tenant's admin pool, so the
// tenant sees what changed what it may do. The root half is skipped while the root tenant has no
// pool, which is the case until EnsureRoot seeds it. Audit is best-effort: nothing here can fail
// the call that made the change.
func (s *Service) auditTenant(
	ctx context.Context, action, tenantID, adminPoolID string, detail map[string]any,
) {
	if s.auditor == nil {
		return
	}
	rootPool := ""
	if root, err := s.GetTenant(ctx, RootTenantID); err == nil {
		rootPool = root.AdminPoolID
	}
	for _, poolID := range tenantAuditPools(rootPool, adminPoolID) {
		s.auditor.AuditPool(ctx, action, poolID, tenantAuditDetail(tenantID, detail))
	}
}

// tenantAuditPools returns the pools an event is written to, without repeating one (the root
// tenant's action would otherwise write the same pool twice).
func tenantAuditPools(rootPool, adminPoolID string) []string {
	pools := make([]string, 0, 2)
	for _, poolID := range []string{rootPool, adminPoolID} {
		if poolID != "" && !slices.Contains(pools, poolID) {
			pools = append(pools, poolID)
		}
	}

	return pools
}

// auditTenantRename records a rename. A platform action goes to both pools, like the rest of the
// tenant lifecycle (ADR 0009, decision 10); a tenant renaming itself writes only in its own admin
// pool, because the operator is not the one who changed it.
func (s *Service) auditTenantRename(ctx context.Context, id, adminPoolID, name string) {
	if s.auditor == nil {
		return
	}
	detail := map[string]any{detailName: name}
	if scope.Tenant(ctx) == id {
		for _, poolID := range tenantAuditPools("", adminPoolID) {
			s.auditor.AuditPool(ctx, auditTenantUpdate, poolID, tenantAuditDetail(id, detail))
		}

		return
	}
	s.auditTenant(ctx, auditTenantUpdate, id, adminPoolID, detail)
}

// tenantAuditDetail copies detail and adds the tenant it is about, so the two AuditPool calls do
// not share a map a consumer could mutate.
func tenantAuditDetail(tenantID string, detail map[string]any) map[string]any {
	out := make(map[string]any, len(detail)+1)
	maps.Copy(out, detail)
	out[detailTenantID] = tenantID

	return out
}
