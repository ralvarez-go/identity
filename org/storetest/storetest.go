// Package storetest is the behavioral suite every org repository must
// pass. The in-memory and Postgres adapters run it, so the repository
// consumers test against cannot drift from the one they deploy. A third-party
// adapter can run it too.
package storetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
	"uuid"

	"go.ralva.dev/identity/v3/org"
	"go.ralva.dev/identity/v3/scope"
)

// page sizes and the page limit the paging cases use.
const (
	listed     = 5
	pageSize   = 2
	pageBudget = 10
	// maxPoolPages bounds a walk through every pool of a shared database.
	maxPoolPages = 5000
	// cloneName is the name of the second row in a duplicate-code case.
	cloneName = "Clone"
	// minPools and minApplications are the smallest ceiling a tenant accepts: its two pools and
	// its console application already count.
	minPools        = 2
	minApplications = 1
)

// Harness is one isolated repository for one test. A write that violates a
// constraint can abort the transaction a Postgres harness runs in, so a test
// makes such a write its last step.
type Harness struct {
	// Store starts empty as far as the test can see.
	Store org.Repository
	// NewUser creates a user row in the default pool, for the memberships'
	// foreign keys and for the granted_by column.
	NewUser func() string
	// NewUserInPool creates the user row in pool, so a membership can name a user
	// of the application's pool.
	NewUserInPool func(pool string) string
}

// suiteCase is one named test function in the store suite.
type suiteCase struct {
	fn   func(t *testing.T, h Harness)
	name string
}

// Run executes the suite. newHarness is called once per test and must return
// an isolated repository: a fresh instance, or one inside a rolled-back
// transaction.
func Run(t *testing.T, newHarness func(t *testing.T) Harness) {
	t.Helper()

	cases := []suiteCase{
		{pools, "Pools"},
		{renamePool, "RenamePool"},
		{poolCodeUnique, "PoolCodeUnique"},
		{poolInUseByAnApplication, "PoolInUseByAnApplication"},
		{applications, "Applications"},
		{updateApplication, "UpdateApplication"},
		{applicationCodeUnique, "ApplicationCodeUnique"},
		{systemApplicationIsProtected, "SystemApplicationIsProtected"},
		{grantNeedsAnApplication, "GrantNeedsAnApplication"},
		{memberships, "Memberships"},
		{listMemberships, "ListMemberships"},
		{paging, "Paging"},
		{repointApplication, "RepointApplication"},
		{crossTenantRepoint, "CrossTenantRepoint"},
		{otherPoolIsolation, "OtherPoolIsolation"},
		{applicationPlatform, "ApplicationPlatform"},
		{applicationHosts, "ApplicationHosts"},
		{poolSuspension, "PoolSuspension"},
		{tenantPoolsSuspension, "TenantPoolsSuspension"},
		{poolTenant, "PoolTenant"},
		{tenants, "Tenants"},
		{tenantLifecycle, "TenantLifecycle"},
		{tenantRename, "TenantRename"},
		{tenantPoolNaming, "TenantPoolNaming"},
		{tenantInUse, "TenantInUse"},
		{tenantCodeUnique, "TenantCodeUnique"},
		{rootTenantProtected, "RootTenantProtected"},
		{tenantQuota, "TenantQuota"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.fn(t, newHarness(t))
		})
	}
}

// code returns a unique code for a pool or application.
func code(prefix string) string {
	return prefix + "-" + uuid.New().String()[:8]
}

// inPool returns the context of app's pool: the applications and memberships of
// a pool are read and written in it.
func inPool(app org.Application) context.Context {
	return scope.WithPool(context.Background(), app.PoolID)
}

func wantErr(t *testing.T, op string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s = %v, want %v", op, got, want)
	}
}

// newPool creates a live pool.
func newPool(t *testing.T, h Harness, prefix string) org.Pool {
	t.Helper()

	pool, err := h.Store.CreatePool(context.Background(), org.Pool{
		ID: uuid.New().String(), Code: code(prefix), Name: "Pool " + prefix,
	})
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}

	return pool
}

// newApplication creates a live application over poolID.
func newApplication(t *testing.T, h Harness, prefix, poolID string) org.Application {
	t.Helper()

	app, err := h.Store.CreateApplication(context.Background(), org.Application{
		ID: uuid.New().String(), Code: code(prefix), Name: "App " + prefix, PoolID: poolID,
	})
	if err != nil {
		t.Fatalf("CreateApplication: %v", err)
	}

	return app
}

// listAllPools pages through every live pool: a shared database can hold more than one page of
// pools other tests left behind, and their ids order at random.
func listAllPools(t *testing.T, h Harness) []org.Pool {
	t.Helper()

	var all []org.Pool
	for after := ""; ; {
		page, err := h.Store.ListPools(context.Background(), org.Page{After: after, Limit: pageBudget})
		if err != nil {
			t.Fatalf("ListPools: %v", err)
		}
		all = append(all, page...)
		if len(page) < pageBudget {
			return all
		}
		after = page[len(page)-1].ID
	}
}

func pools(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	pool := newPool(t, h, "family")
	if pool.CreatedAt.IsZero() {
		t.Error("CreatePool returned no creation time")
	}

	got, err := h.Store.GetPool(ctx, pool.ID)
	if err != nil || got.Code != pool.Code {
		t.Fatalf("GetPool = %+v, %v", got, err)
	}
	got, err = h.Store.GetPoolByCode(ctx, pool.Code)
	if err != nil || got.ID != pool.ID {
		t.Fatalf("GetPoolByCode = %+v, %v", got, err)
	}
	if all := listAllPools(t, h); !slices.ContainsFunc(all, func(p org.Pool) bool { return p.ID == pool.ID }) {
		t.Fatalf("ListPools = %+v; want %s", all, pool.ID)
	}

	if err = h.Store.DeletePool(ctx, pool.ID, ""); err != nil {
		t.Fatalf("DeletePool: %v", err)
	}
	_, err = h.Store.GetPool(ctx, pool.ID)
	wantErr(t, "GetPool after delete", err, org.ErrPoolNotFound)
	_, err = h.Store.GetPoolByCode(ctx, pool.Code)
	wantErr(t, "GetPoolByCode after delete", err, org.ErrPoolNotFound)
	wantErr(t, "DeletePool twice", h.Store.DeletePool(ctx, pool.ID, ""), org.ErrPoolNotFound)

	// A deleted pool's code is reusable.
	again, err := h.Store.CreatePool(ctx, org.Pool{ID: uuid.New().String(), Code: pool.Code, Name: "Again"})
	if err != nil {
		t.Fatalf("a deleted pool's code must be reusable: %v", err)
	}
	if again.ID == pool.ID {
		t.Error("CreatePool returned the deleted pool")
	}
}

func renamePool(t *testing.T, h Harness) {
	t.Helper()

	renamer, ok := h.Store.(org.PoolRenamer)
	if !ok {
		t.Skip("repository does not implement org.PoolRenamer")
	}

	ctx := context.Background()
	pool := newPool(t, h, "rename")

	if err := renamer.RenamePool(ctx, pool.ID, "Renamed"); err != nil {
		t.Fatalf("RenamePool: %v", err)
	}
	if got, _ := h.Store.GetPool(ctx, pool.ID); got.Name != "Renamed" {
		t.Errorf("after RenamePool Name = %q", got.Name)
	}
	wantErr(t, "RenamePool of an unknown pool",
		renamer.RenamePool(ctx, uuid.New().String(), "x"), org.ErrPoolNotFound)
}

func poolCodeUnique(t *testing.T, h Harness) {
	t.Helper()

	existing := newPool(t, h, "taken")

	// Last step: a unique violation aborts a Postgres transaction.
	_, err := h.Store.CreatePool(context.Background(), org.Pool{
		ID: uuid.New().String(), Code: existing.Code, Name: cloneName,
	})
	wantErr(t, "duplicate pool code", err, org.ErrPoolCodeTaken)
}

func poolInUseByAnApplication(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	pool := newPool(t, h, "busy")
	app := newApplication(t, h, "busy", pool.ID)

	wantErr(t, "DeletePool with a live application", h.Store.DeletePool(ctx, pool.ID, ""), org.ErrPoolInUse)
	if err := h.Store.DeleteApplication(inPool(app), app.ID, ""); err != nil {
		t.Fatalf("DeleteApplication: %v", err)
	}
	if err := h.Store.DeletePool(ctx, pool.ID, ""); err != nil {
		t.Errorf("DeletePool after the application was deleted: %v", err)
	}
}

func applications(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	pool := newPool(t, h, "shop")
	app, err := h.Store.CreateApplication(ctx, org.Application{
		ID: uuid.New().String(), Code: code("shop"), Name: "Shop", Description: "the shop",
		PoolID: pool.ID,
	})
	if err != nil {
		t.Fatalf("CreateApplication: %v", err)
	}
	if app.CreatedAt.IsZero() {
		t.Error("CreateApplication returned no creation time")
	}

	// The application and its pool's applications are read and changed in the
	// pool's context; by code is the platform lookup that resolves the pool.
	c := inPool(app)
	got, err := h.Store.GetApplication(c, app.ID)
	if err != nil || got.Description != "the shop" || got.PoolID != pool.ID {
		t.Fatalf("GetApplication = %+v, %v", got, err)
	}
	if got, err = h.Store.GetApplicationByCode(ctx, app.Code); err != nil || got.ID != app.ID {
		t.Fatalf("GetApplicationByCode = %+v, %v", got, err)
	}
	apps, err := h.Store.ListApplications(c, org.Page{Limit: pageBudget})
	if err != nil || !slices.ContainsFunc(apps, func(a org.Application) bool { return a.ID == app.ID }) {
		t.Fatalf("ListApplications = %+v, %v; want %s", apps, err, app.ID)
	}

	if err = h.Store.SetRequireMembership(c, app.ID, true); err != nil {
		t.Fatalf("SetRequireMembership: %v", err)
	}
	if got, _ = h.Store.GetApplication(c, app.ID); !got.RequireMembership {
		t.Error("SetRequireMembership did not stick")
	}
	wantErr(t, "SetRequireMembership of an unknown application",
		h.Store.SetRequireMembership(c, uuid.New().String(), true), org.ErrApplicationNotFound)

	if err = h.Store.DeleteApplication(c, app.ID, ""); err != nil {
		t.Fatalf("DeleteApplication: %v", err)
	}
	_, err = h.Store.GetApplication(c, app.ID)
	wantErr(t, "GetApplication after delete", err, org.ErrApplicationNotFound)
	wantErr(t, "DeleteApplication twice", h.Store.DeleteApplication(c, app.ID, ""), org.ErrApplicationNotFound)

	// The deleted code is tombstoned, not freed: a fresh application may use it
	// without ever colliding with the deleted row, and the by-code lookup
	// resolves only the live one.
	reused, err := h.Store.CreateApplication(ctx, org.Application{
		ID: uuid.New().String(), Code: app.Code, Name: "Reused", PoolID: pool.ID,
	})
	if err != nil {
		t.Fatalf("reusing a deleted application's code: %v", err)
	}
	if got, err := h.Store.GetApplicationByCode(ctx, app.Code); err != nil || got.ID != reused.ID {
		t.Errorf("GetApplicationByCode after reuse = %+v, %v; want %s", got, err, reused.ID)
	}

	// An application needs a live pool.
	_, err = h.Store.CreateApplication(ctx, org.Application{
		ID: uuid.New().String(), Code: code("orphan"), Name: "Orphan", PoolID: uuid.New().String(),
	})
	wantErr(t, "CreateApplication over an unknown pool", err, org.ErrPoolNotFound)
}

func updateApplication(t *testing.T, h Harness) {
	t.Helper()

	editor, ok := h.Store.(org.ApplicationEditor)
	if !ok {
		t.Skip("repository does not implement org.ApplicationEditor")
	}

	app := newApplication(t, h, "edit", newPool(t, h, "edit").ID)
	c := inPool(app)

	if err := editor.UpdateApplication(c, app.ID, "Shop 2", "renamed"); err != nil {
		t.Fatalf("UpdateApplication: %v", err)
	}
	if got, _ := h.Store.GetApplication(c, app.ID); got.Name != "Shop 2" || got.Description != "renamed" {
		t.Errorf("after UpdateApplication = %+v", got)
	}
	wantErr(t, "UpdateApplication of an unknown application",
		editor.UpdateApplication(c, uuid.New().String(), "x", ""), org.ErrApplicationNotFound)
}

func applicationCodeUnique(t *testing.T, h Harness) {
	t.Helper()

	pool := newPool(t, h, "dup")
	existing := newApplication(t, h, "dup", pool.ID)

	// Last step: a unique violation aborts a Postgres transaction.
	_, err := h.Store.CreateApplication(context.Background(), org.Application{
		ID: uuid.New().String(), Code: existing.Code, Name: cloneName, PoolID: pool.ID,
	})
	wantErr(t, "duplicate application code", err, org.ErrApplicationCodeTaken)
}

func systemApplicationIsProtected(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	// A root application lives in a pool of the root tenant (migration 051).
	pool, err := h.Store.CreatePool(ctx, org.Pool{
		ID: uuid.New().String(), Code: code("sys"), Name: "System", TenantID: org.RootTenantID,
	})
	if err != nil {
		t.Fatalf("CreatePool in the root tenant: %v", err)
	}
	app, err := h.Store.CreateApplication(ctx, org.Application{
		ID: uuid.New().String(), Code: code("sys"), Name: "Admin", PoolID: pool.ID, IsRoot: true,
	})
	if err != nil {
		t.Fatalf("CreateApplication: %v", err)
	}

	c := inPool(app)
	wantErr(t, "DeleteApplication of a system application",
		h.Store.DeleteApplication(c, app.ID, ""), org.ErrApplicationProtected)
	if _, err = h.Store.GetApplication(c, app.ID); err != nil {
		t.Errorf("the system application was deleted: %v", err)
	}
}

func memberships(t *testing.T, h Harness) {
	t.Helper()

	pool := newPool(t, h, "invite")
	app := newApplication(t, h, "invite", pool.ID)
	user, other := h.NewUserInPool(pool.ID), h.NewUserInPool(pool.ID)
	c := inPool(app)

	m, err := h.Store.Grant(c, user, app.ID, other)
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if m.Status != org.MembershipActive || m.GrantedBy != other || m.GrantedAt.IsZero() {
		t.Errorf("Grant = %+v", m)
	}
	if got, err := h.Store.GetMembership(c, user, app.ID); err != nil || got.Status != org.MembershipActive {
		t.Fatalf("GetMembership = %+v, %v", got, err)
	}

	if err := h.Store.SetStatus(c, user, app.ID, org.MembershipSuspended); err != nil {
		t.Fatalf("SetStatus: %v", err)
	}
	if got, _ := h.Store.GetMembership(c, user, app.ID); got.Status != org.MembershipSuspended {
		t.Errorf("after SetStatus = %+v", got)
	}
	wantErr(t, "SetStatus of an unknown membership",
		h.Store.SetStatus(c, uuid.New().String(), app.ID, org.MembershipActive), org.ErrMembershipNotFound)

	// Granting again re-activates a suspended membership.
	if _, err := h.Store.Grant(c, user, app.ID, user); err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	if got, _ := h.Store.GetMembership(c, user, app.ID); got.Status != org.MembershipActive {
		t.Errorf("a re-grant did not re-activate: %+v", got)
	}

	wantErr(t, "Revoke an unknown membership",
		h.Store.Revoke(c, uuid.New().String(), app.ID), org.ErrMembershipNotFound)

	if err := h.Store.Revoke(c, user, app.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	_, err = h.Store.GetMembership(c, user, app.ID)
	wantErr(t, "GetMembership after Revoke", err, org.ErrMembershipNotFound)
}

func grantNeedsAnApplication(t *testing.T, h Harness) {
	t.Helper()

	user := h.NewUser()

	// Last step: a foreign-key violation aborts a Postgres transaction.
	_, err := h.Store.Grant(context.Background(), user, uuid.New().String(), user)
	wantErr(t, "Grant over an unknown application", err, org.ErrApplicationNotFound)
}

func listMemberships(t *testing.T, h Harness) {
	t.Helper()

	pool := newPool(t, h, "many")
	app := newApplication(t, h, "many", pool.ID)
	c := inPool(app)
	users := make([]string, 0, listed)
	for range listed {
		id := h.NewUserInPool(pool.ID)
		users = append(users, id)
		if _, err := h.Store.Grant(c, id, app.ID, id); err != nil {
			t.Fatalf("Grant: %v", err)
		}
	}
	slices.Sort(users)

	lister, ok := h.Store.(org.MembershipLister)
	if !ok {
		t.Skip("repository does not implement org.MembershipLister")
	}
	if n, err := lister.CountMemberships(c, app.ID); err != nil || n != listed {
		t.Fatalf("CountMemberships = %d, %v; want %d", n, err, listed)
	}

	var seen []string
	var after string
	for range pageBudget {
		page, err := lister.ListMemberships(c, app.ID, org.Page{After: after, Limit: pageSize})
		if err != nil {
			t.Fatalf("ListMemberships: %v", err)
		}
		for _, m := range page {
			seen = append(seen, m.UserID)
		}
		if len(page) < pageSize {
			break
		}
		after = page[len(page)-1].UserID
	}
	if !slices.Equal(seen, users) {
		t.Errorf("membership paging = %v, want %v (ordered by user id)", seen, users)
	}
}

func paging(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	pools := make([]string, 0, listed)
	for range listed {
		pools = append(pools, newPool(t, h, "page").ID)
	}
	slices.Sort(pools)

	// The table may hold rows seeded before the test (the default pool), so
	// the page is checked for order and for containing every created pool, not
	// for equality with them.
	var seen []string
	var after string
	// The shared database can hold many more pools than this test created, so the walk ends on
	// the short last page, not after a fixed number of pages.
	for range maxPoolPages {
		page, err := h.Store.ListPools(ctx, org.Page{After: after, Limit: pageSize})
		if err != nil {
			t.Fatalf("ListPools: %v", err)
		}
		for _, p := range page {
			seen = append(seen, p.ID)
		}
		if len(page) < pageSize {
			break
		}
		after = page[len(page)-1].ID
	}
	if !slices.IsSorted(seen) {
		t.Errorf("pool paging is not ordered by id: %v", seen)
	}
	created := make([]string, 0, len(pools))
	for _, id := range seen {
		if slices.Contains(pools, id) {
			created = append(created, id)
		}
	}
	if !slices.Equal(created, pools) {
		t.Errorf("pool paging saw %v, want the created pools %v in order", created, pools)
	}
	if len(slices.Compact(slices.Clone(seen))) != len(seen) {
		t.Errorf("pool paging repeated a row: %v", seen)
	}
}

func repointApplication(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	oldPool := newPool(t, h, "from")
	newPool := newPool(t, h, "to")
	app := newApplication(t, h, "move", oldPool.ID)
	user := h.NewUserInPool(oldPool.ID)
	c := inPool(app)
	if _, err := h.Store.Grant(c, user, app.ID, user); err != nil {
		t.Fatalf("Grant: %v", err)
	}

	if err := h.Store.RepointApplication(ctx, app.ID, newPool.ID); err != nil {
		t.Fatalf("RepointApplication: %v", err)
	}
	moved := scope.WithPool(ctx, newPool.ID)
	if got, _ := h.Store.GetApplication(moved, app.ID); got.PoolID != newPool.ID {
		t.Errorf("PoolID = %s, want %s", got.PoolID, newPool.ID)
	}
	// The old pool no longer holds it, and the membership did not travel.
	if _, err := h.Store.GetApplication(c, app.ID); !errors.Is(err, org.ErrApplicationNotFound) {
		t.Errorf("GetApplication from the old pool = %v, want org.ErrApplicationNotFound", err)
	}
	_, err := h.Store.GetMembership(moved, user, app.ID)
	wantErr(t, "a repointed application's membership", err, org.ErrMembershipNotFound)

	wantErr(t, "RepointApplication of an unknown application",
		h.Store.RepointApplication(ctx, uuid.New().String(), newPool.ID), org.ErrApplicationNotFound)

	// Last step: a foreign-key violation aborts a Postgres transaction.
	wantErr(t, "RepointApplication to an unknown pool",
		h.Store.RepointApplication(ctx, app.ID, uuid.New().String()), org.ErrPoolNotFound)
}

// crossTenantRepoint proves an application cannot move to a pool of another tenant: its tenant is
// its pool's, so the move would carry its audience and its credentials across the tenant boundary
// (ADR 0009, R1; migration 052). A move inside the tenant stays allowed, which repointApplication
// covers.
func crossTenantRepoint(t *testing.T, h Harness) {
	t.Helper()

	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}

	ctx := context.Background()
	tenant, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("move"), Name: "Move",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	pool := newPool(t, h, "house")
	app := newApplication(t, h, "cross", pool.ID)

	// Last step: the refusal aborts a Postgres transaction.
	wantErr(t, "RepointApplication to a pool of another tenant",
		h.Store.RepointApplication(ctx, app.ID, tenant.DefaultPoolID), org.ErrCrossTenantRepoint)
}

// otherPoolIsolation proves a call scoped to one pool neither reads nor changes
// an application or a membership of another pool.
func otherPoolIsolation(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	ownerPool, otherPool := newPool(t, h, "iso-owner").ID, newPool(t, h, "iso-other").ID
	app := newApplication(t, h, "iso", ownerPool)
	user := h.NewUserInPool(ownerPool)
	owner, other := inPool(app), scope.WithPool(ctx, otherPool)

	// Reads from the other pool see nothing.
	if _, err := h.Store.GetApplication(other, app.ID); !errors.Is(err, org.ErrApplicationNotFound) {
		t.Errorf("GetApplication from another pool = %v, want org.ErrApplicationNotFound", err)
	}
	apps, err := h.Store.ListApplications(other, org.Page{Limit: pageBudget})
	if err != nil {
		t.Fatalf("ListApplications from another pool: %v", err)
	}
	if slices.ContainsFunc(apps, func(a org.Application) bool { return a.ID == app.ID }) {
		t.Errorf("ListApplications from another pool returned the application")
	}

	// Writes by id from the other pool do nothing.
	var zeroErr error
	zeroErr = h.Store.SetRequireMembership(other, app.ID, true)
	if !errors.Is(zeroErr, org.ErrApplicationNotFound) {
		t.Errorf("SetRequireMembership from another pool = %v, want org.ErrApplicationNotFound", zeroErr)
	}
	zeroErr = h.Store.DeleteApplication(other, app.ID, "")
	if !errors.Is(zeroErr, org.ErrApplicationNotFound) {
		t.Errorf("DeleteApplication from another pool = %v, want org.ErrApplicationNotFound", zeroErr)
	}
	got, err := h.Store.GetApplication(owner, app.ID)
	if err != nil {
		t.Fatalf("GetApplication in the owning pool: %v", err)
	}
	if got.RequireMembership || got.Name != app.Name {
		t.Errorf("the application changed from another pool: %+v", got)
	}

	// A membership can be granted only in the application's pool, and is then
	// invisible from the other one.
	if _, err = h.Store.Grant(other, user, app.ID, user); !errors.Is(err, org.ErrApplicationNotFound) {
		t.Errorf("Grant from another pool = %v, want org.ErrApplicationNotFound", err)
	}
	if _, err = h.Store.Grant(owner, user, app.ID, user); err != nil {
		t.Fatalf("Grant in the owning pool: %v", err)
	}
	if _, err = h.Store.GetMembership(other, user, app.ID); !errors.Is(err, org.ErrMembershipNotFound) {
		t.Errorf("GetMembership from another pool = %v, want org.ErrMembershipNotFound", err)
	}
	zeroErr = h.Store.SetStatus(other, user, app.ID, org.MembershipSuspended)
	if !errors.Is(zeroErr, org.ErrMembershipNotFound) {
		t.Errorf("SetStatus from another pool = %v, want org.ErrMembershipNotFound", zeroErr)
	}
	zeroErr = h.Store.Revoke(other, user, app.ID)
	if !errors.Is(zeroErr, org.ErrMembershipNotFound) {
		t.Errorf("Revoke from another pool = %v, want org.ErrMembershipNotFound", zeroErr)
	}
	if lister, ok := h.Store.(org.MembershipLister); ok {
		if n, err := lister.CountMemberships(other, app.ID); err != nil || n != 0 {
			t.Errorf("CountMemberships from another pool = %d, %v; want 0", n, err)
		}
	}
	if m, err := h.Store.GetMembership(owner, user, app.ID); err != nil || m.Status != org.MembershipActive {
		t.Errorf("the membership changed from another pool: %+v, %v", m, err)
	}
}

// applicationPlatform proves the optional platform lookup: it finds an
// application by id with no pool on the context, in any pool, says "deleted" for
// a soft-deleted row and "not found" for an unknown id.
func applicationPlatform(t *testing.T, h Harness) {
	t.Helper()

	reader, ok := h.Store.(org.ApplicationPlatformReader)
	if !ok {
		t.Skip("repository does not implement org.ApplicationPlatformReader")
	}

	ctx := context.Background()
	poolA, poolB := newPool(t, h, "plat-a").ID, newPool(t, h, "plat-b").ID
	appA, appB := newApplication(t, h, "plat-a", poolA), newApplication(t, h, "plat-b", poolB)

	for _, want := range []org.Application{appA, appB} {
		got, err := reader.GetApplicationPlatform(ctx, want.ID)
		if err != nil {
			t.Fatalf("GetApplicationPlatform(%s): %v", want.Code, err)
		}
		if got.ID != want.ID || got.Code != want.Code || got.PoolID != want.PoolID {
			t.Errorf("GetApplicationPlatform = %+v, want id, code and pool of %+v", got, want)
		}
	}
	_, err := reader.GetApplicationPlatform(ctx, uuid.New().String())
	wantErr(t, "GetApplicationPlatform of an unknown id", err, org.ErrApplicationNotFound)

	if err := h.Store.DeleteApplication(inPool(appA), appA.ID, ""); err != nil {
		t.Fatalf("DeleteApplication: %v", err)
	}
	_, err = reader.GetApplicationPlatform(ctx, appA.ID)
	wantErr(t, "GetApplicationPlatform of a deleted application", err, org.ErrApplicationDeleted)
	if _, err = reader.GetApplicationPlatform(ctx, appB.ID); err != nil {
		t.Errorf("the other application stopped resolving: %v", err)
	}
}

// applicationHosts proves the optional host store: a host registers under an
// application of the pool on the context, is unique across pools, resolves with no
// pool, lists page by page, and goes away with its application.
func applicationHosts(t *testing.T, h Harness) {
	t.Helper()

	hosts, ok := h.Store.(org.HostStore)
	if !ok {
		t.Skip("repository does not implement org.HostStore")
	}

	ctx := context.Background()
	poolA, poolB := newPool(t, h, "host-a").ID, newPool(t, h, "host-b").ID
	appA, appB := newApplication(t, h, "host-a", poolA), newApplication(t, h, "host-b", poolB)
	inA, inB := inPool(appA), inPool(appB)
	hostA, hostA2, hostB := code("a")+".example.com", code("a2")+".example.com", code("b")+".example.com"

	added, err := hosts.AddHost(inA, appA.ID, hostA)
	if err != nil || added.Host != hostA || added.AppID != appA.ID || added.PoolID != poolA {
		t.Fatalf("AddHost = %+v, %v; want the host of %s in pool %s", added, err, appA.ID, poolA)
	}
	if _, err = hosts.AddHost(inA, appA.ID, hostA2); err != nil {
		t.Fatalf("a second host for the same application: %v", err)
	}
	if _, err = hosts.AddHost(inB, appB.ID, hostB); err != nil {
		t.Fatalf("AddHost in pool B: %v", err)
	}

	got, err := hosts.ListApplicationHosts(inA, appA.ID)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListApplicationHosts = %+v, %v; want the 2 hosts", got, err)
	}
	if other, _ := hosts.ListApplicationHosts(inB, appA.ID); len(other) != 0 {
		t.Errorf("pool B lists %d hosts of pool A's application, want 0", len(other))
	}

	// Resolution needs no pool: the edge does not have one yet.
	res, err := hosts.ResolveHost(ctx, hostA)
	if err != nil || res.AppID != appA.ID || res.PoolID != poolA {
		t.Errorf("ResolveHost(%s) = %+v, %v; want application %s in pool %s", hostA, res, err, appA.ID, poolA)
	}
	_, err = hosts.ResolveHost(ctx, "nobody.example.com")
	wantErr(t, "ResolveHost of an unknown host", err, org.ErrHostNotFound)

	// A pool registers only for its own applications, and a host is unique across pools.
	_, err = hosts.AddHost(inB, appA.ID, code("steal")+".example.com")
	wantErr(t, "AddHost for another pool's application", err, org.ErrApplicationNotFound)
	if err = hosts.RemoveHost(inB, hostA); !errors.Is(err, org.ErrHostNotFound) {
		t.Errorf("RemoveHost of another pool's host = %v, want ErrHostNotFound", err)
	}
	if _, err = hosts.ResolveHost(ctx, hostA); err != nil {
		t.Errorf("the host stopped resolving after another pool tried to remove it: %v", err)
	}

	// Listing across pools is the platform's view: keyset by host.
	var all []org.ApplicationHost
	for after := ""; ; {
		page, pageErr := hosts.ListHosts(ctx, org.Page{After: after, Limit: 2})
		if pageErr != nil {
			t.Fatalf("ListHosts: %v", pageErr)
		}
		all = append(all, page...)
		if len(page) < 2 {
			break
		}
		after = page[len(page)-1].Host
	}
	for _, want := range []string{hostA, hostA2, hostB} {
		if !slices.ContainsFunc(all, func(x org.ApplicationHost) bool { return x.Host == want }) {
			t.Errorf("ListHosts is missing %s", want)
		}
	}

	if err = hosts.RemoveHost(inA, hostA2); err != nil {
		t.Fatalf("RemoveHost: %v", err)
	}
	_, err = hosts.ResolveHost(ctx, hostA2)
	wantErr(t, "ResolveHost of a removed host", err, org.ErrHostNotFound)

	// Deleting the application frees its hosts, so the name can be registered again.
	if err = h.Store.DeleteApplication(inA, appA.ID, ""); err != nil {
		t.Fatalf("DeleteApplication: %v", err)
	}
	_, err = hosts.ResolveHost(ctx, hostA)
	wantErr(t, "ResolveHost of a deleted application's host", err, org.ErrHostNotFound)

	// A host that is already taken is the last step: a violation aborts a Postgres transaction.
	_, err = hosts.AddHost(inB, appB.ID, hostB)
	wantErr(t, "AddHost of a taken host", err, org.ErrHostTaken)
}

// poolSuspension proves the optional suspension of a pool: it records when and why, reads back
// through GetPool and ListPools, keeps the first time when suspended again, clears on resume,
// and touches no other pool.
func poolSuspension(t *testing.T, h Harness) {
	t.Helper()

	suspender, ok := h.Store.(org.PoolSuspender)
	if !ok {
		t.Skip("repository does not implement org.PoolSuspender")
	}

	ctx := context.Background()
	pool, other := newPool(t, h, "susp"), newPool(t, h, "susp-other")
	inPool, inOther := scope.WithPool(ctx, pool.ID), scope.WithPool(ctx, other.ID)

	if got, _ := h.Store.GetPool(inPool, pool.ID); got.SuspendedAt != nil || got.Suspended() {
		t.Fatalf("a new pool is suspended: %+v", got)
	}
	if err := suspender.SuspendPool(ctx, pool.ID, "unpaid invoice"); err != nil {
		t.Fatalf("SuspendPool: %v", err)
	}
	got, err := h.Store.GetPool(inPool, pool.ID)
	if err != nil || !got.Suspended() || got.SuspendedAt == nil || got.SuspendedReason != "unpaid invoice" {
		t.Fatalf("GetPool after suspend = %+v, %v; want suspended with the reason", got, err)
	}
	first := *got.SuspendedAt

	// Suspending again replaces the reason and keeps the original time.
	if err = suspender.SuspendPool(ctx, pool.ID, "chargeback"); err != nil {
		t.Fatalf("SuspendPool twice: %v", err)
	}
	got, _ = h.Store.GetPool(inPool, pool.ID)
	if got.SuspendedReason != "chargeback" || got.SuspendedAt == nil || !got.SuspendedAt.Equal(first) {
		t.Errorf("after a second suspend = %+v, want reason chargeback and time %s", got, first)
	}
	if otherPool, _ := h.Store.GetPool(inOther, other.ID); otherPool.Suspended() {
		t.Errorf("suspending one pool suspended another: %+v", otherPool)
	}
	for _, p := range listAllPools(t, h) {
		if p.ID == pool.ID && !p.Suspended() {
			t.Error("ListPools does not report the suspension")
		}
	}

	if err = suspender.ResumePool(ctx, pool.ID); err != nil {
		t.Fatalf("ResumePool: %v", err)
	}
	if got, _ = h.Store.GetPool(inPool, pool.ID); got.Suspended() || got.SuspendedReason != "" {
		t.Errorf("after resume = %+v, want a live pool", got)
	}
	if err = suspender.ResumePool(ctx, pool.ID); err != nil {
		t.Errorf("resuming a live pool = %v, want nil", err)
	}
	unknown := uuid.New().String()
	wantErr(t, "SuspendPool of an unknown pool", suspender.SuspendPool(ctx, unknown, "x"), org.ErrPoolNotFound)
	wantErr(t, "ResumePool of an unknown pool", suspender.ResumePool(ctx, unknown), org.ErrPoolNotFound)
}

// poolTenant proves a pool carries its tenant: a pool created without naming one joins the default
// tenant, one created in the root tenant keeps it, and every read returns it.
func poolTenant(t *testing.T, h Harness) {
	t.Helper()

	ctx := context.Background()
	plain := newPool(t, h, "tenant-plain")
	if plain.TenantID != org.DefaultTenantID {
		t.Errorf("a pool created without a tenant belongs to %q, want the default tenant", plain.TenantID)
	}
	rooted, err := h.Store.CreatePool(ctx, org.Pool{
		ID: uuid.New().String(), Code: code("tenant-root"), Name: "Rooted", TenantID: org.RootTenantID,
	})
	if err != nil || rooted.TenantID != org.RootTenantID {
		t.Fatalf("CreatePool in the root tenant = %+v, %v", rooted, err)
	}

	got, err := h.Store.GetPool(scope.WithPool(ctx, rooted.ID), rooted.ID)
	if err != nil || got.TenantID != org.RootTenantID {
		t.Errorf("GetPool = %+v, %v; want the root tenant", got, err)
	}
	byCode, err := h.Store.GetPoolByCode(ctx, rooted.Code)
	if err != nil || byCode.TenantID != org.RootTenantID {
		t.Errorf("GetPoolByCode = %+v, %v; want the root tenant", byCode, err)
	}
	for _, p := range listAllPools(t, h) {
		if p.ID == plain.ID && p.TenantID != org.DefaultTenantID {
			t.Errorf("ListPools reports tenant %q for a default-tenant pool", p.TenantID)
		}
		if p.ID == rooted.ID && p.TenantID != org.RootTenantID {
			t.Errorf("ListPools reports tenant %q for a root-tenant pool", p.TenantID)
		}
	}

	// A tenant that does not exist is named, not silently replaced by the column default.
	_, err = h.Store.CreatePool(ctx, org.Pool{
		ID: uuid.New().String(), Code: code("tenant-unknown"), Name: "Unknown", TenantID: uuid.New().String(),
	})
	wantErr(t, "CreatePool in an unknown tenant", err, org.ErrTenantNotFound)
}

// tenants proves the two seeded tenants are readable and paged, and that an unknown one is
// ErrTenantNotFound.
func tenants(t *testing.T, h Harness) {
	t.Helper()

	reader, ok := h.Store.(org.TenantReader)
	if !ok {
		t.Skip("repository does not implement org.TenantReader")
	}

	ctx := context.Background()
	def, err := reader.GetTenant(ctx, org.DefaultTenantID)
	if err != nil {
		t.Fatalf("GetTenant(default): %v", err)
	}
	if def.Code != org.DefaultCode || def.AdminPoolID != scope.DefaultPoolID ||
		def.DefaultPoolID != scope.DefaultPoolID {
		t.Errorf("default tenant = %+v, want code %q and the historical default pool", def, org.DefaultCode)
	}
	if def.MaxPools != org.DefaultMaxPools || def.MaxApplications != org.DefaultMaxApplications {
		t.Errorf("default tenant quotas = %d/%d, want %d/%d", def.MaxPools, def.MaxApplications,
			org.DefaultMaxPools, org.DefaultMaxApplications)
	}
	root, err := reader.GetTenant(ctx, org.RootTenantID)
	if err != nil || root.Code != "root" {
		t.Fatalf("GetTenant(root) = %+v, %v; want the seeded root tenant", root, err)
	}
	byCode, err := reader.GetTenantByCode(ctx, org.DefaultCode)
	if err != nil || byCode.ID != org.DefaultTenantID {
		t.Errorf("GetTenantByCode(%q) = %+v, %v; want the default tenant", org.DefaultCode, byCode, err)
	}
	wantErr(t, "GetTenant of an unknown id", getTenantErr(reader, uuid.New().String()), org.ErrTenantNotFound)
	wantErr(t, "GetTenantByCode of an unknown code", getTenantByCodeErr(reader, code("none")), org.ErrTenantNotFound)

	// The shared database may hold tenants seeded before the test, so the walk is checked for
	// order, for the two seeds and for no repeats, not for equality with a fixed list.
	var seen []string
	for after := ""; ; {
		page, pageErr := reader.ListTenants(ctx, org.Page{After: after, Limit: pageSize})
		if pageErr != nil {
			t.Fatalf("ListTenants: %v", pageErr)
		}
		for _, tenant := range page {
			seen = append(seen, tenant.ID)
		}
		if len(page) < pageSize {
			break
		}
		after = page[len(page)-1].ID
	}
	if !slices.IsSorted(seen) {
		t.Errorf("tenant paging is not ordered by id: %v", seen)
	}
	if len(slices.Compact(slices.Clone(seen))) != len(seen) {
		t.Errorf("tenant paging repeated a row: %v", seen)
	}
	for _, id := range []string{org.DefaultTenantID, org.RootTenantID} {
		if !slices.Contains(seen, id) {
			t.Errorf("tenant paging did not report the seeded tenant %s: %v", id, seen)
		}
	}
}

// getTenantErr reads a tenant and returns only its error, so it can be handed to wantErr.
func getTenantErr(reader org.TenantReader, id string) error {
	_, err := reader.GetTenant(context.Background(), id)

	return err //nolint:wrapcheck // the test matches the sentinel with errors.Is
}

// getTenantByCodeErr is getTenantErr for the by-code read.
func getTenantByCodeErr(reader org.TenantReader, code string) error {
	_, err := reader.GetTenantByCode(context.Background(), code)

	return err //nolint:wrapcheck // the test matches the sentinel with errors.Is
}

// tenantPoolsSuspension proves one store call suspends every live pool of a tenant, keeps the first
// suspension time, and one call lifts it.
func tenantPoolsSuspension(t *testing.T, h Harness) {
	t.Helper()

	suspender, ok := h.Store.(org.TenantPoolSuspender)
	if !ok {
		t.Skip("repository does not implement org.TenantPoolSuspender")
	}
	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}

	ctx := context.Background()
	created, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("suspend"), Name: "Suspended",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	ids, err := suspender.SuspendPoolsByTenant(ctx, created.ID, "maintenance")
	if err != nil {
		t.Fatalf("SuspendPoolsByTenant: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("SuspendPoolsByTenant = %d pools, want the two the tenant was born with", len(ids))
	}
	first := make(map[string]time.Time, len(ids))
	for _, id := range ids {
		pool, poolErr := h.Store.GetPool(ctx, id)
		if poolErr != nil || pool.SuspendedAt == nil || pool.SuspendedReason != "maintenance" {
			t.Errorf("pool %s = %+v, %v; want it suspended with the reason", id, pool, poolErr)
			continue
		}
		first[id] = *pool.SuspendedAt
	}
	if _, err = suspender.SuspendPoolsByTenant(ctx, created.ID, "second"); err != nil {
		t.Fatalf("SuspendPoolsByTenant again: %v", err)
	}
	for id, at := range first {
		pool, poolErr := h.Store.GetPool(ctx, id)
		if poolErr != nil || pool.SuspendedAt == nil || !pool.SuspendedAt.Equal(at) ||
			pool.SuspendedReason != "second" {
			t.Errorf("pool %s after the second suspension = %+v, %v; want the first time and the new reason",
				id, pool, poolErr)
		}
	}

	resumer, ok := h.Store.(org.TenantPoolResumer)
	if !ok {
		t.Skip("repository does not implement org.TenantPoolResumer")
	}
	ids, err = resumer.ResumePoolsByTenant(ctx, created.ID)
	if err != nil {
		t.Fatalf("ResumePoolsByTenant: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("ResumePoolsByTenant = %d pools, want the two the tenant was born with", len(ids))
	}
	for _, id := range ids {
		pool, poolErr := h.Store.GetPool(ctx, id)
		if poolErr != nil || pool.SuspendedAt != nil || pool.SuspendedReason != "" {
			t.Errorf("pool %s after the resume = %+v, %v; want it live", id, pool, poolErr)
		}
	}
}

// tenantRename proves a live tenant's name changes and that an unknown tenant is refused.
func tenantRename(t *testing.T, h Harness) {
	t.Helper()

	renamer, ok := h.Store.(org.TenantRenamer)
	if !ok {
		t.Skip("repository does not implement org.TenantRenamer")
	}
	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}
	reader, ok := h.Store.(org.TenantReader)
	if !ok {
		t.Skip("repository does not implement org.TenantReader")
	}

	ctx := context.Background()
	created, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("rename"), Name: "Before",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err = renamer.RenameTenant(ctx, created.ID, "After"); err != nil {
		t.Fatalf("RenameTenant: %v", err)
	}
	if got, readErr := reader.GetTenant(ctx, created.ID); readErr != nil || got.Name != "After" {
		t.Errorf("GetTenant after rename = %+v, %v; want the new name", got, readErr)
	}
	if got, readErr := reader.GetTenantByCode(ctx, created.Code); readErr != nil || got.Name != "After" {
		t.Errorf("GetTenantByCode after rename = %+v, %v; want the new name", got, readErr)
	}
	wantErr(t, "RenameTenant of an unknown tenant", renamer.RenameTenant(ctx, uuid.New().String(), "x"),
		org.ErrTenantNotFound)
}

// tenantPoolNaming proves NameTenantPools leaves a tenant that has its pools alone and reports an
// unknown tenant.
func tenantPoolNaming(t *testing.T, h Harness) {
	t.Helper()

	namer, ok := h.Store.(org.TenantPoolNamer)
	if !ok {
		t.Skip("repository does not implement org.TenantPoolNamer")
	}
	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}
	reader, ok := h.Store.(org.TenantReader)
	if !ok {
		t.Skip("repository does not implement org.TenantReader")
	}

	ctx := context.Background()
	created, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("naming"), Name: "Naming",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err = namer.NameTenantPools(ctx, created.ID, created.DefaultPoolID, created.DefaultPoolID); err != nil {
		t.Fatalf("NameTenantPools on a named tenant: %v", err)
	}
	got, err := reader.GetTenant(ctx, created.ID)
	if err != nil || got.AdminPoolID != created.AdminPoolID || got.DefaultPoolID != created.DefaultPoolID {
		t.Errorf("GetTenant after naming = %+v, %v; want the pools it was created with", got, err)
	}
	wantErr(t, "NameTenantPools of an unknown tenant",
		namer.NameTenantPools(ctx, uuid.New().String(), created.AdminPoolID, created.AdminPoolID),
		org.ErrTenantNotFound)
}

// tenantLifecycle creates a tenant and proves the transaction built its two pools and its console
// application, then deletes it and proves the three rows go with it.
func tenantLifecycle(t *testing.T, h Harness) {
	t.Helper()

	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}
	reader, ok := h.Store.(org.TenantReader)
	if !ok {
		t.Skip("repository does not implement org.TenantReader")
	}
	poolReader, ok := h.Store.(org.TenantPoolReader)
	if !ok {
		t.Skip("repository does not implement org.TenantPoolReader")
	}

	ctx := context.Background()
	created, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("acme"), Name: "Acme",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if created.AdminPoolID == "" || created.DefaultPoolID == "" ||
		created.AdminPoolID == created.DefaultPoolID {
		t.Fatalf("created tenant names pools %q and %q, want two distinct pools",
			created.AdminPoolID, created.DefaultPoolID)
	}
	if got, readErr := reader.GetTenant(ctx, created.ID); readErr != nil || got.AdminPoolID != created.AdminPoolID {
		t.Fatalf("GetTenant after create = %+v, %v", got, readErr)
	}
	if got, readErr := reader.GetTenantByCode(ctx, created.Code); readErr != nil || got.ID != created.ID {
		t.Errorf("GetTenantByCode after create = %+v, %v", got, readErr)
	}

	admin, err := h.Store.GetPool(ctx, created.AdminPoolID)
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	if admin.Code != org.TenantAdminPoolCode(created.Code) || admin.TenantID != created.ID {
		t.Errorf("admin pool = %+v, want code %q in the tenant", admin, org.TenantAdminPoolCode(created.Code))
	}
	def, err := h.Store.GetPool(ctx, created.DefaultPoolID)
	if err != nil {
		t.Fatalf("default pool: %v", err)
	}
	if def.Code != org.TenantDefaultPoolCode(created.Code) || def.TenantID != created.ID {
		t.Errorf("default pool = %+v, want code %q in the tenant", def, org.TenantDefaultPoolCode(created.Code))
	}
	console, err := h.Store.GetApplicationByCode(ctx, org.TenantConsoleCode(created.Code))
	if err != nil || console.PoolID != admin.ID {
		t.Errorf("console application = %+v, %v; want it in the admin pool", console, err)
	}

	// Every pool of the tenant is reachable through the tenant read.
	pools, err := poolReader.ListPoolsByTenant(ctx, created.ID, org.Page{Limit: pageBudget})
	if err != nil || len(pools) != 2 {
		t.Fatalf("ListPoolsByTenant = %d pools, %v; want the two the tenant was born with", len(pools), err)
	}

	if err = writer.DeleteTenant(ctx, created.ID, ""); err != nil {
		t.Fatalf("DeleteTenant: %v", err)
	}
	wantErr(t, "GetTenant after delete", getTenantErr(reader, created.ID), org.ErrTenantNotFound)
	for _, id := range []string{admin.ID, def.ID} {
		if _, poolErr := h.Store.GetPool(ctx, id); !errors.Is(poolErr, org.ErrPoolNotFound) {
			t.Errorf("GetPool(%s) after delete = %v, want the pool gone", id, poolErr)
		}
	}
	if _, appErr := h.Store.GetApplicationByCode(ctx, org.TenantConsoleCode(created.Code)); !errors.Is(
		appErr, org.ErrApplicationNotFound,
	) {
		t.Errorf("console after delete = %v, want it gone", appErr)
	}
	wantErr(t, "DeleteTenant twice", writer.DeleteTenant(ctx, created.ID, ""), org.ErrTenantNotFound)
	wantErr(t, "DeleteTenant of an unknown tenant", writer.DeleteTenant(ctx, uuid.New().String(), ""),
		org.ErrTenantNotFound)
}

// tenantInUse refuses to delete a tenant that owns a pool beyond its two.
func tenantInUse(t *testing.T, h Harness) {
	t.Helper()

	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}

	ctx := context.Background()
	tenant, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("busy"), Name: "Busy",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if _, err = h.Store.CreatePool(ctx, org.Pool{
		ID: uuid.New().String(), Code: code("busy-extra"), Name: "Extra", TenantID: tenant.ID,
	}); err != nil {
		t.Fatalf("CreatePool in the tenant: %v", err)
	}

	wantErr(t, "DeleteTenant that owns another pool", writer.DeleteTenant(ctx, tenant.ID, ""), org.ErrTenantInUse)
}

// tenantCodeUnique refuses a live tenant with the same code.
func tenantCodeUnique(t *testing.T, h Harness) {
	t.Helper()

	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}

	ctx := context.Background()
	existing, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("taken"), Name: "Taken",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	// Last step: a unique violation aborts a Postgres transaction.
	_, err = writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: existing.Code, Name: cloneName,
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
	})
	wantErr(t, "duplicate tenant code", err, org.ErrTenantCodeTaken)
}

// rootTenantProtected proves the seeded root tenant is never deletable.
func rootTenantProtected(t *testing.T, h Harness) {
	t.Helper()

	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}

	wantErr(t, "DeleteTenant(root)", writer.DeleteTenant(context.Background(), org.RootTenantID, ""),
		org.ErrRootTenantProtected)
}

// tenantQuota proves the ceiling is counted per tenant, that the two pools and the console it is
// born with already count, and that the root tenant is exempt.
func tenantQuota(t *testing.T, h Harness) {
	t.Helper()

	writer, ok := h.Store.(org.TenantWriter)
	if !ok {
		t.Skip("repository does not implement org.TenantWriter")
	}

	ctx := context.Background()
	tenant, err := writer.CreateTenant(ctx, org.Tenant{
		ID: uuid.New().String(), Code: code("quota"), Name: "Quota",
		MaxPools: minPools, MaxApplications: minApplications,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	// The two pools it was born with already fill the ceiling.
	_, err = h.Store.CreatePool(ctx, org.Pool{
		ID: uuid.New().String(), Code: code("quota-extra"), Name: "Extra", TenantID: tenant.ID,
	})
	wantErr(t, "CreatePool at the pool ceiling", err, org.ErrTenantQuotaExceeded)

	// The console already fills the application ceiling of the admin pool.
	_, err = h.Store.CreateApplication(ctx, org.Application{
		ID: uuid.New().String(), Code: code("quota-app"), Name: "App", PoolID: tenant.AdminPoolID,
	})
	wantErr(t, "CreateApplication at the application ceiling", err, org.ErrTenantQuotaExceeded)

	// Raising the ceiling is platform work and lets the creation through.
	if err = writer.SetTenantQuotas(ctx, tenant.ID, minPools+1, minApplications+1); err != nil {
		t.Fatalf("SetTenantQuotas: %v", err)
	}
	if _, err = h.Store.CreatePool(ctx, org.Pool{
		ID: uuid.New().String(), Code: code("quota-room"), Name: "Room", TenantID: tenant.ID,
	}); err != nil {
		t.Errorf("CreatePool under the raised ceiling: %v", err)
	}

	// The root tenant is exempt: its row can carry a ceiling the seeded pools already pass.
	if err = writer.SetTenantQuotas(ctx, org.RootTenantID, minPools, minApplications); err != nil {
		t.Fatalf("SetTenantQuotas(root): %v", err)
	}
	for range minPools + 1 {
		if _, err = h.Store.CreatePool(ctx, org.Pool{
			ID: uuid.New().String(), Code: code("root-exempt"), Name: "Exempt", TenantID: org.RootTenantID,
		}); err != nil {
			t.Fatalf("CreatePool in the exempt root tenant: %v", err)
		}
	}

	wantErr(t, "SetTenantQuotas of an unknown tenant", writer.SetTenantQuotas(ctx, uuid.New().String(), 3, 3),
		org.ErrTenantNotFound)
}
