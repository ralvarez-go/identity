package org_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
)

// suspensionBase is a repository with one tenant and its pools, and the per-pool suspension.
type suspensionBase struct {
	org.Repository
	pools    []org.Pool
	tenant   org.Tenant
	oneCalls int
}

// bulkRepo adds the one-statement suspension.
type bulkRepo struct {
	*suspensionBase

	bulkCalls int
}

// oneByOneRepo has only the per-pool suspension.
type oneByOneRepo struct {
	*suspensionBase
}

func (r *suspensionBase) GetTenant(_ context.Context, id string) (org.Tenant, error) {
	if id != r.tenant.ID {
		return org.Tenant{}, org.ErrTenantNotFound
	}

	return r.tenant, nil
}

func (r *suspensionBase) GetTenantByCode(_ context.Context, _ string) (org.Tenant, error) {
	return org.Tenant{}, org.ErrTenantNotFound
}

func (r *suspensionBase) ListTenants(_ context.Context, _ org.Page) ([]org.Tenant, error) {
	return nil, nil
}

func (r *suspensionBase) ListPoolsByTenant(_ context.Context, _ string, _ org.Page) ([]org.Pool, error) {
	return r.pools, nil
}

func (r *suspensionBase) SuspendPool(_ context.Context, _, _ string) error {
	r.oneCalls++

	return nil
}

func (r *suspensionBase) ResumePool(_ context.Context, _ string) error {
	return nil
}

func (r *bulkRepo) SuspendPoolsByTenant(_ context.Context, _, _ string) ([]string, error) {
	r.bulkCalls++
	ids := make([]string, 0, len(r.pools))
	for _, pool := range r.pools {
		ids = append(ids, pool.ID)
	}

	return ids, nil
}

func newSuspensionBase() *suspensionBase {
	return &suspensionBase{
		tenant: org.Tenant{ID: "tenant-a", AdminPoolID: "admin-a"},
		pools:  []org.Pool{{ID: "pool-1"}, {ID: "pool-2"}, {ID: "pool-3"}},
	}
}

// SuspendTenant closes the tenant's pools in one store call when the repository can, instead of a
// transaction per pool.
func TestSuspendTenant_usesOneStoreCallWhenItCan(t *testing.T) {
	t.Parallel()

	repo := &bulkRepo{suspensionBase: newSuspensionBase()}
	svc := org.NewService(repo)
	require.NoError(t, svc.SuspendTenant(context.Background(), repo.tenant.ID, "maintenance"))
	require.Equal(t, 1, repo.bulkCalls)
	require.Zero(t, repo.oneCalls)
}

// Without the bulk capability the per-pool path still works.
func TestSuspendTenant_fallsBackToThePerPoolPath(t *testing.T) {
	t.Parallel()

	repo := &oneByOneRepo{suspensionBase: newSuspensionBase()}
	svc := org.NewService(repo)
	require.NoError(t, svc.SuspendTenant(context.Background(), repo.tenant.ID, "maintenance"))
	require.Equal(t, len(repo.pools), repo.oneCalls)
}

// The bulk path still leaves one pool.suspend event per pool and the tenant.suspend event.
func TestSuspendTenant_theBulkPathAuditsEachPool(t *testing.T) {
	t.Parallel()

	repo := &bulkRepo{suspensionBase: newSuspensionBase()}
	auditor := &recordingAuditor{}
	svc := org.NewService(repo, org.WithAuditor(auditor))
	require.NoError(t, svc.SuspendTenant(context.Background(), repo.tenant.ID, "maintenance"))
	require.Equal(t, []string{"pool-1", "pool-2", "pool-3"}, auditor.poolsFor("pool.suspend"))
	require.Equal(t, []string{"admin-a"}, auditor.poolsFor("tenant.suspend"))
}
