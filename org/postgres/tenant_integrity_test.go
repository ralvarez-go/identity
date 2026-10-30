package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"uuid"

	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/org"
)

// The three guards of migration 052: final deletion, the tenant code shape and the application's
// tenant, which is its pool's (ADR 0009, R1).

// ADR 0009: a deleted row never comes back. Reviving one would re-activate a pool whose code
// another pool may own, a tenant whose pools went with it, or an application under a tombstoned
// code; the platform creates a new row instead.
func TestRows_aDeletionIsFinal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	pool := testhelper.NewPool(t, testPool)
	app := testhelper.NewApplication(t, testPool, pool)

	tenant := uuid.New().String()
	if _, err := testPool.Exec(
		ctx, `INSERT INTO tenants (id, code, name) VALUES ($1::text::uuid, $2, 'Final')`,
		tenant, "final-"+uuid.New().String(),
	); err != nil {
		t.Fatalf("insert tenant: %v", err)
	}

	for name, row := range map[string]struct{ table, id string }{
		"pool":        {"user_pools", pool},
		"application": {"applications", app},
		"tenant":      {"tenants", tenant},
	} {
		if _, err := testPool.Exec(
			ctx, `UPDATE `+row.table+` SET deleted_at = now() WHERE id = $1::text::uuid`, row.id,
		); err != nil {
			t.Fatalf("%s: soft delete: %v", name, err)
		}
		if _, err := testPool.Exec(
			ctx, `UPDATE `+row.table+` SET deleted_at = NULL WHERE id = $1::text::uuid`, row.id,
		); !pgerr.HasCode(err, sqlstateCheckViolation) {
			t.Errorf("%s: restore = %v, want %s", name, err, sqlstateCheckViolation)
		}
	}
}

// The tenant code has the shape of the codes derived from it: 1-55 characters of a-z, 0-9 and '-',
// which leaves room for `<code>-default` inside the 63 a pool code allows (migration 052).
func TestTenantCodes_theShapeHoldsAtTheDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, code := range map[string]string{
		"upper case":     "Acme",
		"underscore":     "acme_1",
		"leading hyphen": "-acme",
		"blank":          "",
		"too long":       strings.Repeat("a", 56),
	} {
		if _, err := testPool.Exec(
			ctx, `INSERT INTO tenants (code, name) VALUES ($1, 'Shape')`, code,
		); !pgerr.HasCode(err, sqlstateCheckViolation) {
			t.Errorf("%s tenant code %q = %v, want %s", name, code, err, sqlstateCheckViolation)
		}
	}

	id := uuid.New().String()
	if _, err := testPool.Exec(
		ctx, `INSERT INTO tenants (id, code, name) VALUES ($1::text::uuid, $2, 'Shape')`,
		id, "shape-"+uuid.New().String(),
	); err != nil {
		t.Errorf("a tenant in the shape: %v", err)
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(ctx, `DELETE FROM tenants WHERE id = $1::text::uuid`, id)
	})
}

// An application's tenant is its pool's, so a move to another tenant's pool is refused: it would
// carry the audience and every credential minted for it across the boundary (migration 052).
func TestApplications_thePoolMoveStaysInsideTheTenant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewStore(testPool)

	tenant, err := store.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: "move-" + uuid.New().String(), Name: "Move",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	t.Cleanup(func() { cleanupTenant(t, tenant.ID) })

	pool := testhelper.NewPool(t, testPool) // a pool of the default tenant
	app := testhelper.NewApplication(t, testPool, pool)
	t.Cleanup(func() {
		_, _ = testPool.Exec(ctx, `DELETE FROM applications WHERE id = $1::text::uuid`, app)
	})

	err = store.RepointApplication(ctx, app, tenant.DefaultPoolID)
	if !errors.Is(err, org.ErrCrossTenantRepoint) {
		t.Errorf("RepointApplication across tenants = %v, want org.ErrCrossTenantRepoint", err)
	}

	// A direct write gets the trigger's code; it is what the store maps.
	_, err = testPool.Exec(
		ctx, `UPDATE applications SET pool_id = $2::text::uuid WHERE id = $1::text::uuid`,
		app, tenant.DefaultPoolID,
	)
	if !pgerr.HasCode(err, sqlstateCrossTenantRepoint) {
		t.Errorf("a direct cross-tenant repoint = %v, want %s", err, sqlstateCrossTenantRepoint)
	}
}
