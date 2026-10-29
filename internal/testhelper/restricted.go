package testhelper

import (
	"context"
	"sync"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/v2/migrations/rls"
)

const (
	// restrictedRole is the login-less role RestrictedPool connects as: an
	// ordinary application role, subject to the policies.
	restrictedRole = "rls_app"
	// platformRole is the login-less role PlatformPool connects as: the
	// documented platform role, which bypasses the policies.
	platformRole = "rls_platform"
)

// rlsMu serializes the one-time setup of the policies and the roles.
var rlsMu sync.Mutex

// RestrictedPool turns the row-level-security policies on in admin's database
// (once) and returns a pool whose connections run as a role they apply to. The
// container's own login role is a superuser, which skips row-level security
// always, so a test of the policies needs this second pool. The policies stay in
// the database for the rest of the package's tests, which run as the superuser
// and are unaffected.
func RestrictedPool(t *testing.T, admin *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()

	return poolAs(t, admin, restrictedRole, "")
}

// PlatformPool is RestrictedPool's counterpart: a pool whose connections run as
// a role that bypasses the policies, the way an operator's connection does when
// it administers pools or runs a job across them. It turns the policies on, if
// they are not on yet, so a test can prove what the platform role can do that
// the application role cannot.
func PlatformPool(t *testing.T, admin *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()

	return poolAs(t, admin, platformRole, "BYPASSRLS")
}

// poolAs creates role (with attrs, if empty) and returns a pool that switches to
// it on every connection.
func poolAs(t *testing.T, admin *pgxpool.Pool, role, attrs string) *pgxpool.Pool {
	t.Helper()
	rlsMu.Lock()
	defer rlsMu.Unlock()
	ctx := t.Context()

	enablePolicies(ctx, t, admin)
	var exists bool
	if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).
		Scan(&exists); err != nil {
		t.Fatalf("look up role: %v", err)
	}
	if !exists {
		mustExec(ctx, t, admin, `CREATE ROLE `+role+` NOLOGIN `+attrs)
		mustExec(ctx, t, admin, `GRANT ALL ON ALL TABLES IN SCHEMA public TO `+role)
		mustExec(ctx, t, admin, `GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO `+role)
	}

	cfg := admin.Config().Copy()
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, `SET ROLE `+role)

		return err //nolint:wrapcheck // test setup
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("pool as %s: %v", role, err)
	}
	t.Cleanup(pool.Close)

	return pool
}

// enablePolicies applies rls.Enable once per database. The caller holds rlsMu.
func enablePolicies(ctx context.Context, t *testing.T, admin *pgxpool.Pool) {
	t.Helper()

	var policies int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_policies WHERE policyname = 'pool_isolation'`).
		Scan(&policies); err != nil {
		t.Fatalf("count policies: %v", err)
	}
	if policies == 0 {
		mustExec(ctx, t, admin, rls.Enable())
	}
}

func mustExec(ctx context.Context, t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%.60q: %v", sql, err)
	}
}

// NewPool inserts a user pool through admin (bypassing the policies) and returns its id.
func NewPool(t *testing.T, admin *pgxpool.Pool) string {
	t.Helper()
	id := uuid.New().String()
	mustExec(
		t.Context(),
		t,
		admin,
		`INSERT INTO user_pools (id, code, name) VALUES ($1::text::uuid, $1::text, $1::text)`,
		id,
	)

	return id
}

// NewUser inserts a user in poolID through admin and returns its id.
func NewUser(t *testing.T, admin *pgxpool.Pool, poolID string) string {
	t.Helper()
	id := uuid.New().String()
	mustExec(t.Context(), t, admin, `INSERT INTO users (id, email, name, password_hash, pool_id)
	   VALUES ($1::text::uuid, $1::text || '@example.com', 'n', 'h', $2::text::uuid)`, id, poolID)

	return id
}

// NewApplication inserts an application in poolID through admin and returns its id.
func NewApplication(t *testing.T, admin *pgxpool.Pool, poolID string) string {
	t.Helper()
	id := uuid.New().String()
	mustExec(t.Context(), t, admin, `INSERT INTO applications (id, code, name, pool_id)
	   VALUES ($1::text::uuid, $1::text, $1::text, $2::text::uuid)`, id, poolID)

	return id
}
