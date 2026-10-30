package postgres

import (
	"context"
	"testing"
	"uuid"

	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/org"
)

const (
	directInsertPool = `INSERT INTO user_pools (id, code, name, tenant_id)
	   VALUES ($1::text::uuid, $2, $2, $3::text::uuid)`
	directInsertApplication = `INSERT INTO applications (id, code, name, pool_id)
	   VALUES ($1::text::uuid, $2, $2, $3::text::uuid)`
)

// newTightTenant creates a tenant born at its ceiling: its two pools and its console.
func newTightTenant(t *testing.T) org.Tenant {
	t.Helper()
	ctx := context.Background()
	id := uuid.New().String()
	tenant, err := NewStore(testPool).CreateTenant(ctx, org.Tenant{
		ID: id, Code: "tight-" + uuid.New().String(), Name: "Tight",
		MaxPools: 2, MaxApplications: 1,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	t.Cleanup(func() { cleanupTenant(t, id) })

	return tenant
}

// ADR 0009, decision 9: the ceiling is the tenant's, not the service's. A direct insert past it is
// refused by the database, whatever the role; the service's check is the fast path, not the only
// one.
func TestQuota_theDatabaseRefusesADirectInsertPastTheCeiling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tenant := newTightTenant(t)

	_, err := testPool.Exec(
		ctx, directInsertPool, uuid.New().String(), "extra-"+uuid.New().String(), tenant.ID,
	)
	if !pgerr.HasCode(err, sqlstateTenantQuota) {
		t.Errorf("a direct pool insert at the ceiling = %v, want %s", err, sqlstateTenantQuota)
	}
	_, err = testPool.Exec(
		ctx, directInsertApplication, uuid.New().String(), "extra-"+uuid.New().String(),
		tenant.AdminPoolID,
	)
	if !pgerr.HasCode(err, sqlstateTenantQuota) {
		t.Errorf("a direct application insert at the ceiling = %v, want %s", err, sqlstateTenantQuota)
	}

	// The ceiling is read, not a blanket refusal: one more slot lets the insert through.
	if _, err = testPool.Exec(
		ctx, `UPDATE tenants SET max_pools = 3, max_applications = 2 WHERE id = $1::text::uuid`, tenant.ID,
	); err != nil {
		t.Fatalf("raise the ceilings: %v", err)
	}
	if _, err = testPool.Exec(
		ctx, directInsertPool, uuid.New().String(), "room-"+uuid.New().String(), tenant.ID,
	); err != nil {
		t.Errorf("a direct pool insert with room = %v, want it accepted", err)
	}
	if _, err = testPool.Exec(
		ctx, directInsertApplication, uuid.New().String(), "room-"+uuid.New().String(), tenant.AdminPoolID,
	); err != nil {
		t.Errorf("a direct application insert with room = %v, want it accepted", err)
	}
}

// The same insert from the tenant's own connection: the policy lets it write its tenant, the quota
// trigger is what stops it.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestQuota_theDatabaseRefusesATenantConnectionPastTheCeiling(t *testing.T) {
	ctx := context.Background()
	tenant := newTightTenant(t)
	restricted := testhelper.RestrictedPool(t, testPool)

	err := asApp(
		ctx, t, restricted, tenant.AdminPoolID, tenant.ID, directInsertPool,
		uuid.New().String(), "extra-"+uuid.New().String(), tenant.ID,
	)
	if !pgerr.HasCode(err, sqlstateTenantQuota) {
		t.Errorf("a tenant connection past its ceiling = %v, want %s", err, sqlstateTenantQuota)
	}
}
