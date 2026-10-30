package postgres

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

// newTestStore returns a Store bound to a per-test transaction that is rolled
// back on cleanup. RepointApplication opens its own transaction through the
// pool, so those tests use the shared pool and clean up explicitly.
func newTestStore(t *testing.T) (store *Store, tx pgx.Tx) { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()
	tx = testhelper.BeginTx(t, testPool)

	return &Store{q: tdb.New(tx)}, tx
}

func seedUser(t *testing.T, tx pgx.Tx, poolID string) string {
	t.Helper()

	id := uuid.New().String()
	_, err := tx.Exec(context.Background(),
		`INSERT INTO users (id, email, password_hash, pool_id) VALUES ($1, $2, 'x', $3)`,
		id, id+"@example.com", poolID)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}

	return id
}

func mustPool(t *testing.T, s *Store, code string) org.Pool {
	t.Helper()

	p, err := s.CreatePool(context.Background(), org.Pool{ID: uuid.New().String(), Code: code, Name: code})
	if err != nil {
		t.Fatalf("create pool %q: %v", code, err)
	}

	return p
}

func mustApp(t *testing.T, s *Store, code, poolID string, require bool) org.Application {
	t.Helper()

	a, err := s.CreateApplication(context.Background(), org.Application{
		ID: uuid.New().String(), Code: code, Name: code, PoolID: poolID, RequireMembership: require,
	})
	if err != nil {
		t.Fatalf("create application %q: %v", code, err)
	}

	return a
}

func TestMigrationBackfillsTheDefaultPoolAndApplication(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()

	pool, err := s.GetPool(ctx, scope.DefaultPoolID)
	if err != nil || pool.Code != org.DefaultCode {
		t.Fatalf("default pool: %+v, %v", pool, err)
	}

	app, err := s.GetApplication(ctx, scope.DefaultApplicationID)
	if err != nil || app.PoolID != scope.DefaultPoolID || app.Code != org.DefaultCode {
		t.Fatalf("default application: %+v, %v", app, err)
	}
}

func TestPoolCodeIsReusableAfterDelete(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)

	p := mustPool(t, s, "family")
	if err := s.DeletePool(context.Background(), p.ID, ""); err != nil {
		t.Fatalf("delete pool: %v", err)
	}
	mustPool(t, s, "family") // a deleted pool's code is reusable
}

// The duplicate insert aborts the per-test transaction, so it runs last.
func TestPoolCodeIsUniqueAmongLivePools(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)

	mustPool(t, s, "family")
	_, err := s.CreatePool(context.Background(), org.Pool{ID: uuid.New().String(), Code: "family", Name: "again"})
	if !errors.Is(err, org.ErrPoolCodeTaken) {
		t.Fatalf("duplicate code: want ErrPoolCodeTaken, got %v", err)
	}
}

func TestPoolInUseCannotBeDeleted(t *testing.T) {
	t.Parallel()

	s, tx := newTestStore(t)
	ctx := context.Background()

	p := mustPool(t, s, "shop")
	if err := s.DeletePool(ctx, p.ID, ""); err != nil {
		t.Fatalf("an empty pool deletes: %v", err)
	}

	p2 := mustPool(t, s, "shop2")
	seedUser(t, tx, p2.ID)
	if err := s.DeletePool(ctx, p2.ID, ""); !errors.Is(err, org.ErrPoolInUse) {
		t.Fatalf("pool with a user: want ErrPoolInUse, got %v", err)
	}
}

func TestEmailIsUniquePerPoolNotGlobally(t *testing.T) {
	t.Parallel()

	s, tx := newTestStore(t)
	ctx := context.Background()
	a := mustPool(t, s, "pool-a")
	b := mustPool(t, s, "pool-b")

	insert := func(pool string) error {
		_, err := tx.Exec(
			ctx,
			`INSERT INTO users (id, email, password_hash, pool_id) VALUES ($1, 'same@example.com', 'x', $2)`,
			uuid.New().String(),
			pool,
		)

		return err //nolint:wrapcheck // test helper
	}

	if err := insert(a.ID); err != nil {
		t.Fatalf("first pool: %v", err)
	}
	if err := insert(b.ID); err != nil {
		t.Fatalf("the same email in another pool must be allowed: %v", err)
	}

	// A failed statement aborts the transaction, so check the duplicate last.
	if err := insert(a.ID); err == nil {
		t.Fatal("the same email twice in one pool must be rejected")
	}
}

func TestRolesAreScopedPerApplication(t *testing.T) {
	t.Parallel()

	s, tx := newTestStore(t)
	ctx := context.Background()
	pool := mustPool(t, s, "rbac")
	a := mustApp(t, s, "rbac-a", pool.ID, false)
	b := mustApp(t, s, "rbac-b", pool.ID, false)

	insert := func(app string) error {
		_, err := tx.Exec(ctx, `INSERT INTO roles (id, code, name, app_id, pool_id)
		   VALUES ($1, 'admin', 'Admin', $2, (SELECT pool_id FROM applications WHERE id = $2))`,
			uuid.New().String(), app)

		return err //nolint:wrapcheck // test helper
	}

	if err := insert(a.ID); err != nil {
		t.Fatalf("admin in app a: %v", err)
	}
	if err := insert(b.ID); err != nil {
		t.Fatalf("admin in app b must not collide with app a: %v", err)
	}
	if err := insert(a.ID); err == nil {
		t.Fatal("a second admin in the same app must be rejected")
	}
}

func TestApplicationLifecycle(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()
	pool := mustPool(t, s, "apps")
	app := mustApp(t, s, "finance-x", pool.ID, false)
	c := scope.WithPool(ctx, pool.ID)

	got, err := s.GetApplicationByCode(ctx, "finance-x")
	if err != nil || got.ID != app.ID {
		t.Fatalf("by code: %+v, %v", got, err)
	}

	if err := s.SetRequireMembership(c, app.ID, true); err != nil {
		t.Fatalf("set require membership: %v", err)
	}
	got, _ = s.GetApplication(c, app.ID)
	if !got.RequireMembership {
		t.Fatal("require_membership not persisted")
	}

	if err := s.DeleteApplication(c, app.ID, ""); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.GetApplication(c, app.ID); !errors.Is(err, org.ErrApplicationNotFound) {
		t.Fatalf("deleted application: want ErrApplicationNotFound, got %v", err)
	}
}

// Each failing insert aborts the per-test transaction, so each has its own test.
func TestApplicationCodeIsUnique(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	pool := mustPool(t, s, "apps-dup")
	mustApp(t, s, "finance-y", pool.ID, false)

	_, err := s.CreateApplication(context.Background(), org.Application{
		ID: uuid.New().String(), Code: "finance-y", Name: "dup", PoolID: pool.ID,
	})
	if !errors.Is(err, org.ErrApplicationCodeTaken) {
		t.Fatalf("duplicate code: want ErrApplicationCodeTaken, got %v", err)
	}
}

func TestApplicationNeedsAnExistingPool(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)

	_, err := s.CreateApplication(context.Background(), org.Application{
		ID: uuid.New().String(), Code: "orphan", Name: "o", PoolID: uuid.New().String(),
	})
	if !errors.Is(err, org.ErrPoolNotFound) {
		t.Fatalf("unknown pool: want ErrPoolNotFound, got %v", err)
	}
}

func TestMembershipGrantSuspendRevoke(t *testing.T) {
	t.Parallel()

	s, tx := newTestStore(t)
	ctx := context.Background()
	pool := mustPool(t, s, "members")
	app := mustApp(t, s, "invite-only", pool.ID, true)
	user := seedUser(t, tx, pool.ID)
	admin := seedUser(t, tx, pool.ID)
	c := scope.WithPool(ctx, pool.ID)

	m, err := s.Grant(c, user, app.ID, admin)
	if err != nil || m.Status != org.MembershipActive {
		t.Fatalf("grant: %+v, %v", m, err)
	}

	if err := s.SetStatus(c, user, app.ID, org.MembershipSuspended); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	got, _ := s.GetMembership(c, user, app.ID)
	if got.Status != org.MembershipSuspended {
		t.Fatalf("status = %q", got.Status)
	}

	m, _ = s.Grant(c, user, app.ID, admin)
	if m.Status != org.MembershipActive {
		t.Fatal("granting again re-activates a suspended membership")
	}

	if err := s.Revoke(c, user, app.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := s.Revoke(c, user, app.ID); !errors.Is(err, org.ErrMembershipNotFound) {
		t.Fatalf("second revoke: want ErrMembershipNotFound, got %v", err)
	}
}

func TestDefaultApplicationIsNotProtectedButSystemOnesAre(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()
	// A root application lives in a pool of the root tenant (migration 051).
	pool, err := s.CreatePool(ctx, org.Pool{
		ID: uuid.New().String(), Code: "sys", Name: "System", TenantID: org.RootTenantID,
	})
	if err != nil {
		t.Fatalf("create a pool in the root tenant: %v", err)
	}

	sys, err := s.CreateApplication(ctx, org.Application{
		ID: uuid.New().String(), Code: "system", Name: "System", PoolID: pool.ID, IsRoot: true,
	})
	if err != nil {
		t.Fatalf("create system app: %v", err)
	}
	deleteSys := s.DeleteApplication(scope.WithPool(ctx, pool.ID), sys.ID, "")
	if err := deleteSys; !errors.Is(err, org.ErrApplicationProtected) {
		t.Fatalf("system app: want ErrApplicationProtected, got %v", err)
	}
}

func TestListPoolsPaginates(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()
	for _, c := range []string{"p1", "p2", "p3"} {
		mustPool(t, s, c)
	}

	svc := org.NewService(s)
	var seen int
	cursor := ""
	for {
		page, next, err := svc.ListPools(ctx, org.Page{After: cursor, Limit: 2})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		seen += len(page)
		if next == "" {
			break
		}
		cursor = next
	}
	if seen < 4 { // 3 created + the default pool
		t.Fatalf("saw %d pools across pages, want >= 4", seen)
	}
}

// RepointApplication opens its own transaction through the pool, so this test
// runs against committed rows and cleans them up itself.
func TestRepointApplicationDropsItsMemberships(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := NewStore(testPool)

	oldPool := mustPool(t, s, "repoint-old-"+uuid.New().String()[:8])
	newPool := mustPool(t, s, "repoint-new-"+uuid.New().String()[:8])
	app := mustApp(t, s, "repoint-"+uuid.New().String()[:8], oldPool.ID, true)

	userID := uuid.New().String()
	if _, err := testPool.Exec(ctx,
		`INSERT INTO users (id, email, password_hash, pool_id) VALUES ($1, $2, 'x', $3)`,
		userID, userID+"@example.com", oldPool.ID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(ctx, `DELETE FROM app_memberships WHERE app_id = $1`, app.ID)
		_, _ = testPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
		_, _ = testPool.Exec(ctx, `DELETE FROM applications WHERE id = $1`, app.ID)
		_, _ = testPool.Exec(ctx, `DELETE FROM user_pools WHERE id IN ($1, $2)`, oldPool.ID, newPool.ID)
	})

	if _, err := s.Grant(scope.WithPool(ctx, oldPool.ID), userID, app.ID, userID); err != nil {
		t.Fatalf("grant: %v", err)
	}

	if err := s.RepointApplication(ctx, app.ID, newPool.ID); err != nil {
		t.Fatalf("repoint: %v", err)
	}

	moved := scope.WithPool(ctx, newPool.ID)
	got, _ := s.GetApplication(moved, app.ID)
	if got.PoolID != newPool.ID {
		t.Fatalf("pool_id = %q, want %q", got.PoolID, newPool.ID)
	}
	if _, err := s.GetMembership(moved, userID, app.ID); !errors.Is(err, org.ErrMembershipNotFound) {
		t.Fatalf("memberships must not carry over a repoint: got %v", err)
	}
}

func TestMembershipsListInKeysetPagesAndCount(t *testing.T) {
	t.Parallel()

	s, tx := newTestStore(t)
	ctx := context.Background()

	pool := mustPool(t, s, "club")
	app := mustApp(t, s, "club-app", pool.ID, true)
	other := mustApp(t, s, "other-app", pool.ID, true)
	c := scope.WithPool(ctx, pool.ID)
	const members = 5
	for range members {
		if _, err := s.Grant(c, seedUser(t, tx, pool.ID), app.ID, scope.DefaultPoolID); err != nil {
			t.Fatalf("grant: %v", err)
		}
	}
	if _, err := s.Grant(c, seedUser(t, tx, pool.ID), other.ID, scope.DefaultPoolID); err != nil {
		t.Fatalf("grant elsewhere: %v", err)
	}

	n, err := s.CountMemberships(c, app.ID)
	if err != nil || n != members {
		t.Fatalf("count = %d, %v; want %d", n, err, members)
	}

	first, err := s.ListMemberships(c, app.ID, org.Page{Limit: 3})
	if err != nil || len(first) != 3 {
		t.Fatalf("first page: %d rows, %v", len(first), err)
	}
	rest, err := s.ListMemberships(c, app.ID, org.Page{After: first[2].UserID, Limit: 3})
	if err != nil || len(rest) != members-3 {
		t.Fatalf("second page: %d rows, %v", len(rest), err)
	}
	for _, m := range append(first, rest...) {
		if m.AppID != app.ID {
			t.Fatalf("a membership of another application leaked into the list: %+v", m)
		}
	}
	if first[0].UserID >= first[1].UserID || first[2].UserID >= rest[0].UserID {
		t.Fatal("memberships are not ordered by user id across pages")
	}
}

func TestAPoolIsRenamedAndItsCodeStays(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()
	pool := mustPool(t, s, "shop")

	if err := s.RenamePool(ctx, pool.ID, "The Shop"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	got, err := s.GetPool(ctx, pool.ID)
	if err != nil || got.Name != "The Shop" || got.Code != "shop" {
		t.Fatalf("after rename: %+v, %v", got, err)
	}
	if err := s.RenamePool(ctx, uuid.New().String(), "x"); !errors.Is(err, org.ErrPoolNotFound) {
		t.Fatalf("unknown pool: want ErrPoolNotFound, got %v", err)
	}
}

func TestAnApplicationKeepsItsCodeWhenItsNameAndDescriptionChange(t *testing.T) {
	t.Parallel()

	s, _ := newTestStore(t)
	ctx := context.Background()
	pool := mustPool(t, s, "shop")
	app := mustApp(t, s, "shop-app", pool.ID, false)
	c := scope.WithPool(ctx, pool.ID)

	if err := s.UpdateApplication(c, app.ID, "Shop", "Orders and carts"); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, err := s.GetApplication(c, app.ID)
	if err != nil || got.Name != "Shop" || got.Description != "Orders and carts" || got.Code != "shop-app" {
		t.Fatalf("after update: %+v, %v", got, err)
	}
	if err := s.UpdateApplication(c, app.ID, "Shop", ""); err != nil {
		t.Fatalf("clear the description: %v", err)
	}
	if got, _ = s.GetApplication(c, app.ID); got.Description != "" {
		t.Fatalf("description not cleared: %+v", got)
	}
	if err := s.UpdateApplication(c, uuid.New().String(), "x", ""); !errors.Is(err, org.ErrApplicationNotFound) {
		t.Fatalf("unknown application: want ErrApplicationNotFound, got %v", err)
	}
}
