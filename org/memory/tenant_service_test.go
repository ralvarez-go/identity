package memory_test

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/org/memory"
	"github.com/ralvarezdev/identity/v2/scope"
)

// poolRecorder records the audit events of the pool and tenant lifecycle.
type poolRecorder struct {
	events []auditRecord
	mu     sync.Mutex
}

// auditRecord is one recorded event.
type auditRecord struct {
	action string
	poolID string
}

// newTenantService returns the org use cases over a fresh in-memory store.
func newTenantService() (*org.Service, *memory.Store) {
	store := memory.NewStore()

	return org.NewService(store), store
}

func TestCreateTenant_fillsTheDefaultsAndBuildsThePools(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	tenant, err := svc.CreateTenant(context.Background(), org.Tenant{Code: "acme", Name: "  Acme  "})
	require.NoError(t, err)
	require.Equal(t, "Acme", tenant.Name)
	require.Equal(t, org.DefaultMaxPools, tenant.MaxPools)
	require.Equal(t, org.DefaultMaxApplications, tenant.MaxApplications)
	require.NotEmpty(t, tenant.ID)
	require.NotEqual(t, tenant.AdminPoolID, tenant.DefaultPoolID)

	admin, err := svc.GetPool(context.Background(), tenant.AdminPoolID)
	require.NoError(t, err)
	require.Equal(t, org.TenantAdminPoolCode(tenant.Code), admin.Code)
	require.Equal(t, tenant.ID, admin.TenantID)

	console, err := svc.GetApplicationByCode(context.Background(), org.TenantConsoleCode(tenant.Code))
	require.NoError(t, err)
	require.Equal(t, tenant.AdminPoolID, console.PoolID)
}

func TestCreateTenant_validatesTheInput(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()

	_, err := svc.CreateTenant(ctx, org.Tenant{Code: "Acme", Name: "Acme"})
	require.ErrorIs(t, err, org.ErrInvalidCode)
	_, err = svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "  "})
	require.ErrorIs(t, err, org.ErrInvalidName)
	_, err = svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme", MaxPools: 1})
	require.ErrorIs(t, err, org.ErrInvalidQuota)
	_, err = svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme", MaxApplications: -1})
	require.ErrorIs(t, err, org.ErrInvalidQuota)
}

func TestCreateTenant_refusesADuplicateCode(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	_, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)
	_, err = svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme again"})
	require.ErrorIs(t, err, org.ErrTenantCodeTaken)
}

func TestDeleteTenant_removesTheThreeRows(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	tenant, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)

	require.NoError(t, svc.DeleteTenant(ctx, tenant.ID, ""))
	_, err = svc.GetTenant(ctx, tenant.ID)
	require.ErrorIs(t, err, org.ErrTenantNotFound)
	_, err = svc.GetPool(ctx, tenant.AdminPoolID)
	require.ErrorIs(t, err, org.ErrPoolNotFound)
	_, err = svc.GetApplicationByCode(ctx, org.TenantConsoleCode(tenant.Code))
	require.ErrorIs(t, err, org.ErrApplicationNotFound)
}

func TestSuspendAndResumeTenant_reachEveryPool(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	tenant, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)
	extra, err := svc.CreatePool(scope.WithTenant(context.Background(), tenant.ID), "acme-extra", "Extra")
	require.NoError(t, err)

	require.NoError(t, svc.SuspendTenant(ctx, tenant.ID, "unpaid invoice"))
	for _, id := range []string{tenant.AdminPoolID, tenant.DefaultPoolID, extra.ID} {
		pool, getErr := svc.GetPool(ctx, id)
		require.NoError(t, getErr)
		require.True(t, pool.Suspended(), "pool %s is live after suspending its tenant", id)
		require.Equal(t, "unpaid invoice", pool.SuspendedReason)
	}
	// Another tenant is untouched.
	other, err := svc.CreateTenant(ctx, org.Tenant{Code: "other", Name: "Other"})
	require.NoError(t, err)
	require.NoError(t, svc.SuspendTenant(ctx, other.ID, "another"))
	require.NoError(t, svc.ResumeTenant(ctx, tenant.ID))
	pool, err := svc.GetPool(ctx, extra.ID)
	require.NoError(t, err)
	require.False(t, pool.Suspended())
	pool, err = svc.GetPool(ctx, other.AdminPoolID)
	require.NoError(t, err)
	require.True(t, pool.Suspended(), "resuming one tenant resumed another")
}

func TestSuspendTenant_needsAReasonAndAKnownTenant(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	require.ErrorIs(t, svc.SuspendTenant(context.Background(), org.DefaultTenantID, "  "), org.ErrSuspensionReason)
	require.ErrorIs(t, svc.SuspendTenant(context.Background(), "00000000-0000-7000-8000-00000000dead", "x"),
		org.ErrTenantNotFound)
}

func TestSetTenantQuotas_validatesTheCeilingAndTheTenant(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	tenant, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)

	require.ErrorIs(t, svc.SetTenantQuotas(ctx, tenant.ID, 1, 10), org.ErrInvalidQuota)
	require.ErrorIs(t, svc.SetTenantQuotas(ctx, tenant.ID, 2, 0), org.ErrInvalidQuota)
	require.NoError(t, svc.SetTenantQuotas(ctx, tenant.ID, 3, 2))
	require.ErrorIs(t, svc.SetTenantQuotas(ctx, "00000000-0000-7000-8000-00000000dead", 3, 2),
		org.ErrTenantNotFound)
}

// A tenant administrator creating a pool through the service is held to the tenant on the context.
func TestCreatePool_refusesBeyondTheCeiling(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	tenant, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme", MaxPools: 2})
	require.NoError(t, err)

	_, err = svc.CreatePool(scope.WithTenant(ctx, tenant.ID), "acme-one-too-many", "One too many")
	require.ErrorIs(t, err, org.ErrTenantQuotaExceeded)
}

// RenameTenant: a tenant renames itself, the platform and the root tenant rename any, and a
// context scoped to another tenant is refused.
func TestRenameTenant_holdsTheCallToItsOwnTenantOrThePlatform(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	first, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)
	second, err := svc.CreateTenant(ctx, org.Tenant{Code: "globex", Name: "Globex"})
	require.NoError(t, err)

	require.NoError(t, svc.RenameTenant(scope.WithTenant(ctx, first.ID), first.ID, "  Acme Inc  "))
	renamed, err := svc.GetTenant(ctx, first.ID)
	require.NoError(t, err)
	require.Equal(t, "Acme Inc", renamed.Name)
	require.NoError(t, svc.RenameTenant(ctx, second.ID, "Globex Inc"))
	require.NoError(t, svc.RenameTenant(scope.WithTenant(ctx, org.RootTenantID), second.ID, "Globex SA"))

	require.ErrorIs(t, svc.RenameTenant(scope.WithTenant(ctx, first.ID), second.ID, "Stolen"),
		org.ErrTenantMismatch)
	require.ErrorIs(t, svc.RenameTenant(ctx, first.ID, "   "), org.ErrInvalidName)
	require.ErrorIs(t, svc.RenameTenant(ctx, "00000000-0000-7000-8000-00000000dead", "x"),
		org.ErrTenantNotFound)
}

func (r *poolRecorder) AuditPool(_ context.Context, action, poolID string, _ map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, auditRecord{action: action, poolID: poolID})
}

func (r *poolRecorder) poolsFor(action string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var pools []string
	for _, event := range r.events {
		if event.action == action {
			pools = append(pools, event.poolID)
		}
	}

	return pools
}

// A tenant suspension leaves the per-pool events the pool suspension already emits and one
// tenant.suspend in the tenant's admin pool (the root pool joins once EnsureRoot seeds it).
func TestSuspendTenant_auditsTheTenantAndItsPools(t *testing.T) {
	t.Parallel()

	recorder := &poolRecorder{}
	store := memory.NewStore()
	svc := org.NewService(store, org.WithAuditor(recorder))
	ctx := context.Background()
	tenant, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)

	require.NoError(t, svc.SuspendTenant(ctx, tenant.ID, "unpaid invoice"))
	require.Equal(t, []string{tenant.AdminPoolID}, recorder.poolsFor("tenant.suspend"))
	require.ElementsMatch(t, []string{tenant.AdminPoolID, tenant.DefaultPoolID}, recorder.poolsFor("pool.suspend"))

	require.NoError(t, svc.ResumeTenant(ctx, tenant.ID))
	require.Equal(t, []string{tenant.AdminPoolID}, recorder.poolsFor("tenant.resume"))
}

func TestTenantLifecycle_isPlatformOnly(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	tenant, err := svc.CreateTenant(ctx, org.Tenant{Code: "acme", Name: "Acme"})
	require.NoError(t, err)
	scoped := scope.WithTenant(ctx, tenant.ID)

	_, err = svc.CreateTenant(scoped, org.Tenant{Code: "other", Name: "Other"})
	require.ErrorIs(t, err, org.ErrPlatformOnly)
	require.ErrorIs(t, svc.DeleteTenant(scoped, tenant.ID, ""), org.ErrPlatformOnly)
	require.ErrorIs(t, svc.SetTenantQuotas(scoped, tenant.ID, 3, 3), org.ErrPlatformOnly)
	require.ErrorIs(t, svc.SuspendTenant(scoped, tenant.ID, "x"), org.ErrPlatformOnly)
	require.ErrorIs(t, svc.ResumeTenant(scoped, tenant.ID), org.ErrPlatformOnly)

	// The root tenant is where the operators act.
	require.NoError(t, svc.SetTenantQuotas(scope.WithTenant(ctx, org.RootTenantID), tenant.ID, 3, 3))
}

func TestGetPool_refusesAnotherTenantsPool(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()
	mine, err := svc.CreateTenant(ctx, org.Tenant{Code: "mine", Name: "Mine"})
	require.NoError(t, err)
	theirs, err := svc.CreateTenant(ctx, org.Tenant{Code: "theirs", Name: "Theirs"})
	require.NoError(t, err)

	scoped := scope.WithTenant(ctx, mine.ID)
	_, err = svc.GetPool(scoped, theirs.AdminPoolID)
	require.ErrorIs(t, err, org.ErrPoolNotFound)
	pool, err := svc.GetPool(scoped, mine.AdminPoolID)
	require.NoError(t, err)
	require.Equal(t, mine.ID, pool.TenantID)
}

// The root tenant holds the operators: suspending it would lock out whoever could lift the
// suspension. Resuming stays allowed, so a root pool closed some other way can be reopened.
func TestSuspendTenant_refusesTheRootTenant(t *testing.T) {
	t.Parallel()

	svc, _ := newTenantService()
	ctx := context.Background()

	require.ErrorIs(t, svc.SuspendTenant(ctx, org.RootTenantID, "audit"), org.ErrRootTenantProtected)

	_, err := svc.EnsureRoot(ctx)
	require.NoError(t, err)
	require.ErrorIs(t, svc.SuspendTenant(ctx, org.RootTenantID, "audit"), org.ErrRootTenantProtected)
	require.NoError(t, svc.ResumeTenant(ctx, org.RootTenantID))
}
