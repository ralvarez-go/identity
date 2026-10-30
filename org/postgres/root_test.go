package postgres

import (
	"context"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/org"
)

// EnsureRoot runs inside the test's transaction: the root tenant is shared by the whole database,
// so nothing it seeds may outlive the test.
func TestEnsureRoot_seedsAndThenAdoptsTheRootPoolAndApplication(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	svc := org.NewService(s)
	ctx := context.Background()

	first, err := svc.EnsureRoot(ctx)
	if err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	if first.Pool.TenantID != org.RootTenantID || first.Tenant.AdminPoolID != first.Pool.ID ||
		first.Tenant.DefaultPoolID != first.Pool.ID {
		t.Errorf("root = %+v; want one pool of the root tenant named as both of its pools", first)
	}
	if !first.App.IsRoot || first.App.PoolID != first.Pool.ID {
		t.Errorf("root application = %+v; want a root application in the root pool", first.App)
	}

	second, err := svc.EnsureRoot(ctx)
	if err != nil {
		t.Fatalf("second EnsureRoot: %v", err)
	}
	if second.Pool.ID != first.Pool.ID || second.App.ID != first.App.ID {
		t.Errorf("second EnsureRoot = %+v; want the rows of the first %+v", second, first)
	}
}

func TestNameTenantPools_leavesANamedTenantAlone(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()
	first, err := org.NewService(s).EnsureRoot(ctx)
	if err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	other := mustPoolIn(t, s, "other-root-pool", org.RootTenantID)

	if err = s.NameTenantPools(ctx, org.RootTenantID, other.ID, other.ID); err != nil {
		t.Fatalf("NameTenantPools on a named tenant: %v", err)
	}
	tenant, err := s.GetTenant(ctx, org.RootTenantID)
	if err != nil || tenant.AdminPoolID != first.Pool.ID {
		t.Errorf("tenant = %+v, %v; want the first pool kept", tenant, err)
	}
}

// mustPoolIn creates a pool of tenantID.
func mustPoolIn(t *testing.T, s *Store, code, tenantID string) org.Pool {
	t.Helper()

	p, err := s.CreatePool(
		context.Background(),
		org.Pool{ID: uuid.New().String(), Code: code, Name: code, TenantID: tenantID},
	)
	if err != nil {
		t.Fatalf("create pool %q: %v", code, err)
	}

	return p
}
