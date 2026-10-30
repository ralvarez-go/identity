package postgres

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

// The statements a tenant-scoped connection must not run on its own tenant row (migration 049).
const (
	raisePoolsSQL         = `UPDATE tenants SET max_pools = 500 WHERE id = $1::text::uuid`
	raiseApplicationsSQL  = `UPDATE tenants SET max_applications = 500 WHERE id = $1::text::uuid`
	changeTenantCodeSQL   = `UPDATE tenants SET code = code || '-x' WHERE id = $1::text::uuid`
	softDeleteTenantSQL   = `UPDATE tenants SET deleted_at = now() WHERE id = $1::text::uuid`
	repointTenantPoolsSQL = `UPDATE tenants SET admin_pool_id = $2::text::uuid WHERE id = $1::text::uuid`
	renameTenantSQL       = `UPDATE tenants SET name = 'Renamed' WHERE id = $1::text::uuid`
)

// ADR 0009, decision 13: the ceilings, the code, the deletion and the two pools of a tenant belong
// to the platform. A connection whose tenant setting is the tenant's may rename it — the catalog
// grants tenant:update — and change nothing else.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestTenants_theGuardKeepsThePlatformColumnsFromTheTenant(t *testing.T) {
	ctx := context.Background()
	restricted := testhelper.RestrictedPool(t, testPool)
	id, tenantCode := uuid.New().String(), "guard-"+uuid.New().String()
	tenant, err := NewStore(testPool).CreateTenant(ctx, org.Tenant{
		ID: id, Code: tenantCode, Name: "Guard",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	t.Cleanup(func() { cleanupTenant(t, id) })

	if err = asApp(ctx, t, restricted, tenant.AdminPoolID, id, renameTenantSQL, id); err != nil {
		t.Errorf("the tenant could not rename itself: %v", err)
	}
	for name, stmt := range map[string]string{
		"raise max_pools":        raisePoolsSQL,
		"raise max_applications": raiseApplicationsSQL,
		"change the code":        changeTenantCodeSQL,
		"soft-delete the tenant": softDeleteTenantSQL,
	} {
		err = asApp(ctx, t, restricted, tenant.AdminPoolID, id, stmt, id)
		if err == nil || !pgerr.HasCode(err, sqlstateInsufficientPrivilege) {
			t.Errorf("%s = %v, want the guard to refuse it with 42501", name, err)
		}
	}
	err = asApp(
		ctx, t, restricted, tenant.AdminPoolID, id, repointTenantPoolsSQL, id, tenant.DefaultPoolID,
	)
	if err == nil || !pgerr.HasCode(err, sqlstateInsufficientPrivilege) {
		t.Errorf("repoint the tenant pools = %v, want the guard to refuse it with 42501", err)
	}

	// The platform role keeps the columns.
	if _, err = testPool.Exec(ctx, raisePoolsSQL, id); err != nil {
		t.Errorf("the platform role could not raise the ceiling: %v", err)
	}
}

// SetTenantQuotas through the application role answers ErrPlatformRoleRequired instead of a raw
// Postgres error: the guard refuses the write and the store maps SQLSTATE 42501.
//
//nolint:paralleltest // it commits the policies to the package's shared database
func TestTenants_SetTenantQuotasNeedsThePlatformRole(t *testing.T) {
	ctx := context.Background()
	restricted := testhelper.RestrictedPool(t, testPool)
	id := uuid.New().String()
	if _, err := NewStore(testPool).CreateTenant(ctx, org.Tenant{
		ID: id, Code: "quota-" + uuid.New().String(), Name: "Quota",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	}); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	t.Cleanup(func() { cleanupTenant(t, id) })

	err := NewStore(restricted, WithRowLevelSecurity()).SetTenantQuotas(
		scope.WithTenant(ctx, id), id, 5, 5,
	)
	if !errors.Is(err, org.ErrPlatformRoleRequired) {
		t.Errorf("SetTenantQuotas as the application role = %v, want org.ErrPlatformRoleRequired", err)
	}
}
