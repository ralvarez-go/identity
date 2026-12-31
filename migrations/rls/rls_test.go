package rls_test

import (
	"context"
	"flag"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/identity/v3/internal/testhelper"
	"go.ralva.dev/identity/v3/migrations/rls"
	"go.ralva.dev/identity/v3/scope"
)

// openRead is the one table whose rows every pool may read (host_lookup).
const openRead = "application_hosts"

// tenantsTable is the table the tenant setting guards (ADR 0009); a call with only a pool reads none of it.
const tenantsTable = "tenants"

const (
	poolB = "00000000-0000-7000-8000-0000000000b1"
	appB  = "00000000-0000-7000-8000-0000000000b2"
	userA = "00000000-0000-7000-8000-0000000000a3"
	userB = "00000000-0000-7000-8000-0000000000b3"
)

const (
	tenantA = "00000000-0000-7000-8000-0000000000d1"
	tenantB = "00000000-0000-7000-8000-0000000000d2"
	poolA   = "00000000-0000-7000-8000-0000000000d3"
	poolA2  = "00000000-0000-7000-8000-0000000000d4"
	poolOfB = "00000000-0000-7000-8000-0000000000d5"
	poolNew = "00000000-0000-7000-8000-0000000000d6"

	setTenant      = `SELECT set_config('app.tenant_id', $1, true)`
	setPool        = `SELECT set_config('app.pool_id', $1, true)`
	insertTenant   = `INSERT INTO tenants (id, code, name) VALUES ($1::text::uuid, $1::text, 'T')`
	insertTenantPl = `INSERT INTO user_pools (id, code, name, tenant_id) VALUES ($1::text::uuid, $1::text, 'P', $2::text::uuid)`
)

var testPool *pgxpool.Pool

// covered are the tables Enable puts a policy on.
var covered = []string{
	"user_pools", "users", "accounts", "applications", "audit_events", "access_tokens", "refresh_tokens",
	"one_time_tokens", "backup_codes", "webauthn_credentials", "personal_access_tokens", "trusted_devices",
	"user_roles", "roles", "permissions", "service_accounts", "app_memberships", "role_permissions",
	"application_hosts", "tenants", "invitations",
}

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		// Container-backed package: the unit tier (-short) runs without Docker.
		fmt.Fprintln(os.Stderr, "skipping: container-backed tests need -short off")
		os.Exit(0)
	}
	pool, cleanup, err := testhelper.StartPostgres()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testPool = pool
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func mustExec(ctx context.Context, t *testing.T, tx pgx.Tx, sql string, args ...any) {
	t.Helper()
	if _, err := tx.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%.60q: %v", sql, err)
	}
}

// seed gives each of the default pool and pool B a user and one row in every
// child table it can hold, on top of what the migrations seed (the default
// pool, its application and its roles and permissions).
func seed(ctx context.Context, t *testing.T, tx pgx.Tx) {
	t.Helper()
	mustExec(ctx, t, tx, `INSERT INTO user_pools (id, code, name) VALUES ($1, 'b', 'b')`, poolB)
	mustExec(ctx, t, tx, `INSERT INTO applications (id, code, name, pool_id) VALUES ($1, 'b', 'b', $2)`, appB, poolB)
	mustExec(ctx, t, tx, `INSERT INTO permissions (code, pool_id) VALUES ('rls.test', $1::text::uuid)`,
		scope.DefaultPoolID)
	mustExec(ctx, t, tx, `INSERT INTO role_permissions (role_id, permission_id, pool_id)
	   SELECT r.id, p.id, p.pool_id FROM roles r, permissions p WHERE p.code = 'rls.test' LIMIT 1`)
	for _, u := range []struct{ id, pool, app, email string }{
		{userA, scope.DefaultPoolID, scope.DefaultApplicationID, "a@example.com"},
		{userB, poolB, appB, "b@example.com"},
	} {
		mustExec(
			ctx,
			t,
			tx,
			`INSERT INTO users (id, email, name, password_hash, pool_id) VALUES ($1, $2, 'n', 'h', $3)`,
			u.id,
			u.email,
			u.pool,
		)
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO access_tokens (user_id, hash, expires_at, pool_id, app_id)
			   VALUES ($1::text::uuid, 'at-' || $1::text, now() + interval '1 h', $2::text::uuid, $3::text::uuid)`,
				[]any{u.id, u.pool, u.app}},
			{`INSERT INTO refresh_tokens (user_id, hash, expires_at, pool_id, app_id)
			   VALUES ($1::text::uuid, 'rt-' || $1::text, now() + interval '1 h', $2::text::uuid, $3::text::uuid)`,
				[]any{u.id, u.pool, u.app}},
			{`INSERT INTO one_time_tokens (user_id, kind, hash, expires_at, pool_id, app_id)
			   VALUES ($1::text::uuid, 'email_verification', 'ot-' || $1::text, now() + interval '1 h',
			           $2::text::uuid, $3::text::uuid)`,
				[]any{u.id, u.pool, u.app}},
			{`INSERT INTO backup_codes (user_id, hash, pool_id)
			   VALUES ($1::text::uuid, 'bc', $2::text::uuid)`, []any{u.id, u.pool}},
			{`INSERT INTO webauthn_credentials (id, user_id, public_key, pool_id)
			   VALUES ('wc-' || $1::text, $1::text::uuid, '\x01', $2::text::uuid)`, []any{u.id, u.pool}},
			{`INSERT INTO trusted_devices (id, user_id, token_hash, expires_at, pool_id, app_id)
			   VALUES (gen_random_uuid(), $1::text::uuid, 'td-' || $1::text, now() + interval '1 h',
			           $2::text::uuid, $3::text::uuid)`,
				[]any{u.id, u.pool, u.app}},
		} {
			mustExec(ctx, t, tx, stmt.sql, stmt.args...)
		}
		mustExec(
			ctx,
			t,
			tx,
			`INSERT INTO personal_access_tokens (user_id, name, token_hash, token_prefix, pool_id, app_id)
		   VALUES ($1::text::uuid, 'n', 'pat-' || $1::text, 'p', $2::text::uuid, $3::text::uuid)`,
			u.id,
			u.pool,
			u.app,
		)
		mustExec(ctx, t, tx, `INSERT INTO accounts (user_id, provider, subject, pool_id)
		   VALUES ($1::text::uuid, 'p', 's-' || $1::text, $2::text::uuid)`, u.id, u.pool)
		mustExec(
			ctx,
			t,
			tx,
			`INSERT INTO audit_events (pool_id, action, outcome) VALUES ($1::text::uuid, 'x', 'success')`,
			u.pool,
		)
		mustExec(
			ctx,
			t,
			tx,
			`INSERT INTO app_memberships (user_id, app_id, granted_by, pool_id)
			   VALUES ($1::text::uuid, $2::text::uuid, $1::text::uuid, $3::text::uuid)`,
			u.id,
			u.app,
			u.pool,
		)
		mustExec(ctx, t, tx, `INSERT INTO application_hosts (host, app_id, pool_id)
		   VALUES ('h-' || $1::text, $1::text::uuid, $2::text::uuid)`, u.app, u.pool)
		mustExec(ctx, t, tx, `INSERT INTO service_accounts (client_id, name, app_id, secret_hash, pool_id)
		   VALUES ('c-' || $1::text, 'n', $1::text::uuid, 'h', $2::text::uuid)`, u.app, u.pool)
	}
}

// counts returns the number of rows of every covered table that a role subject
// to the policies sees with app.pool_id set to pool ("" leaves it unset).
func counts(ctx context.Context, t *testing.T, tx pgx.Tx, pool string) map[string]int {
	t.Helper()

	return countsAs(ctx, t, tx, "rls_probe", pool)
}

// countsAs is counts as an arbitrary role.
func countsAs(ctx context.Context, t *testing.T, tx pgx.Tx, role, pool string) map[string]int {
	t.Helper()
	mustExec(ctx, t, tx, `SET LOCAL ROLE `+role)
	defer mustExec(ctx, t, tx, `RESET ROLE`)
	if pool != "" {
		mustExec(ctx, t, tx, `SELECT set_config('app.pool_id', $1, true)`, pool)
	}
	out := map[string]int{}
	for _, table := range covered {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		out[table] = n
	}

	return out
}

// TestBypassRoleSeesEveryPool pins the claim the platform role rests on: a role
// with BYPASSRLS ignores the policies whether or not the setting is present, so
// it can administer pools and run a job across them. The application role, with
// no setting, sees nothing.
//
//nolint:paralleltest // it seeds the same fixed rows another test does
func TestBypassRoleSeesEveryPool(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	for _, sql := range []string{
		`CREATE ROLE rls_bypass NOLOGIN BYPASSRLS`,
		`GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_bypass`,
		`CREATE ROLE rls_plain NOLOGIN`,
		`GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_plain`,
	} {
		mustExec(ctx, t, tx, sql)
	}
	seed(ctx, t, tx)

	total := map[string]int{}
	for _, table := range covered {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		total[table] = n
	}

	bypass := countsAs(ctx, t, tx, "rls_bypass", "")
	for _, table := range covered {
		if bypass[table] != total[table] {
			t.Errorf("%s: the bypass role sees %d rows with no setting, want every %d",
				table, bypass[table], total[table])
		}
	}
	if plain := countsAs(ctx, t, tx, "rls_plain", ""); plain["users"] != 0 {
		t.Errorf("the application role sees %d users with no setting, want 0", plain["users"])
	}
}

func TestEnable_isolatesEveryTenantTableByPool(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	mustExec(ctx, t, tx, `CREATE ROLE rls_probe NOLOGIN`)
	mustExec(ctx, t, tx, `GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_probe`)
	seed(ctx, t, tx)

	total := map[string]int{}
	for _, table := range covered {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(new(int)); err != nil {
			t.Fatal(err)
		}
	}
	// The owner (a superuser here) bypasses the policies, so this is the real total.
	for _, table := range covered {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		total[table] = n
	}

	unset := counts(ctx, t, tx, "")
	def := counts(ctx, t, tx, scope.DefaultPoolID)
	b := counts(ctx, t, tx, poolB)
	for _, table := range covered {
		if table == openRead || table == tenantsTable {
			continue // see TestApplicationHosts_* and TestTenantPolicies_*
		}
		if unset[table] != 0 {
			t.Errorf("%s: %d rows visible with no pool, want 0 (fail closed)", table, unset[table])
		}
		if def[table]+b[table] != total[table] {
			t.Errorf("%s: default %d + pool B %d != total %d; the policy leaks or hides rows",
				table, def[table], b[table], total[table])
		}
	}
	for _, table := range []string{"users", "access_tokens", "refresh_tokens", "one_time_tokens", "backup_codes",
		"webauthn_credentials", "personal_access_tokens", "trusted_devices", "accounts", "audit_events",
		"app_memberships", "service_accounts", "applications", "user_pools"} {
		if b[table] != 1 {
			t.Errorf("%s: pool B sees %d rows, want exactly its 1", table, b[table])
		}
		if def[table] < 1 {
			t.Errorf("%s: the default pool sees no rows", table)
		}
	}
	for _, table := range []string{"roles", "permissions", "role_permissions", "user_roles"} {
		if b[table] != 0 {
			t.Errorf("%s: pool B sees %d rows of the default application, want 0", table, b[table])
		}
	}
	if def["roles"] == 0 || def["permissions"] == 0 || def["role_permissions"] == 0 {
		t.Errorf("the default pool lost its roles (%d), permissions (%d) or role permissions (%d)",
			def["roles"], def["permissions"], def["role_permissions"])
	}

	// A write for another pool is refused by WITH CHECK. Last: it aborts the transaction.
	mustExec(ctx, t, tx, `SET LOCAL ROLE rls_probe`)
	mustExec(ctx, t, tx, `SELECT set_config('app.pool_id', $1, true)`, scope.DefaultPoolID)
	if _, err := tx.Exec(
		ctx,
		`INSERT INTO users (email, name, password_hash, pool_id) VALUES ('x@example.com', 'n', 'h', $1)`,
		poolB,
	); err == nil {
		t.Error("the default pool inserted a user into pool B, want the policy to refuse it")
	}
}

func TestDisable_restoresVisibility(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	mustExec(ctx, t, tx, rls.Disable())
	mustExec(ctx, t, tx, `CREATE ROLE rls_probe NOLOGIN`)
	mustExec(ctx, t, tx, `GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_probe`)
	var policies int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_policies WHERE policyname = 'pool_isolation'`).
		Scan(&policies); err != nil ||
		policies != 0 {
		t.Errorf("policies after Disable = %d (%v), want 0", policies, err)
	}
}

// TestApplicationHosts_readIsOpenAndWriteIsScoped: the edge resolves a host before it
// knows the pool, so every role reads every host; a pool still writes only its own.
//
//nolint:paralleltest // it seeds the same fixed rows another test does
func TestApplicationHosts_readIsOpenAndWriteIsScoped(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	mustExec(ctx, t, tx, `CREATE ROLE rls_probe NOLOGIN`)
	mustExec(ctx, t, tx, `GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_probe`)
	seed(ctx, t, tx)
	mustExec(ctx, t, tx, `SET LOCAL ROLE rls_probe`)

	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM application_hosts`).Scan(&n); err != nil || n < 2 {
		t.Fatalf("with no pool, hosts visible = %d (%v), want every host", n, err)
	}
	mustExec(ctx, t, tx, `SELECT set_config('app.pool_id', $1, true)`, poolB)
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM application_hosts`).Scan(&n); err != nil || n < 2 {
		t.Errorf("in pool B, hosts visible = %d (%v), want every host", n, err)
	}
	// Writes: another pool's host cannot be changed or removed, and none can be registered for it.
	tag, err := tx.Exec(ctx, `DELETE FROM application_hosts WHERE pool_id = $1::text::uuid`, scope.DefaultPoolID)
	if err != nil || tag.RowsAffected() != 0 {
		t.Errorf("pool B deleted %d hosts of the default pool (%v), want 0", tag.RowsAffected(), err)
	}
	tag, err = tx.Exec(
		ctx,
		`UPDATE application_hosts SET host = host || 'x' WHERE pool_id = $1::text::uuid`,
		scope.DefaultPoolID,
	)
	if err != nil || tag.RowsAffected() != 0 {
		t.Errorf("pool B renamed %d hosts of the default pool (%v), want 0", tag.RowsAffected(), err)
	}
	if tag, err = tx.Exec(ctx, `DELETE FROM application_hosts WHERE pool_id = $1::text::uuid`, poolB); err != nil ||
		tag.RowsAffected() != 1 {
		t.Errorf("pool B removed %d of its own hosts (%v), want 1", tag.RowsAffected(), err)
	}
	// Last: a refused insert aborts the transaction.
	if _, err = tx.Exec(ctx, `INSERT INTO application_hosts (host, app_id, pool_id)
	   VALUES ('stolen.example.com', $1::text::uuid, $2::text::uuid)`, scope.DefaultApplicationID, scope.DefaultPoolID); err == nil {
		t.Error("pool B registered a host for the default pool, want the policy to refuse it")
	}
}

// idsOf lists the fixture ids a role subject to the policies sees in table with the given settings.
func idsOf(ctx context.Context, t *testing.T, tx pgx.Tx, table, poolSetting, tenantSetting string) []string {
	t.Helper()
	mustExec(ctx, t, tx, `SET LOCAL ROLE rls_probe`)
	defer mustExec(ctx, t, tx, `RESET ROLE`)
	// Both settings are set on every call, empty when they do not apply: they last for the whole
	// transaction, so a value left by the previous call would leak into this one.
	mustExec(ctx, t, tx, setPool, poolSetting)
	mustExec(ctx, t, tx, setTenant, tenantSetting)
	rows, err := tx.Query(ctx, `SELECT id::text FROM `+table+` WHERE id::text = ANY($1) ORDER BY id`,
		[]string{tenantA, tenantB, poolA, poolA2, poolOfB})
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}

	return out
}

// TestTenantPolicies_tenantsAndPoolsFollowTheTenantSetting: ADR 0009. tenants is readable only through the
// tenant setting; user_pools through the pool setting (its own row) or the tenant setting (every pool of
// that tenant), the first policy that is not a single equality; with neither, nothing is visible.
//
//nolint:paralleltest // it seeds fixed rows
func TestTenantPolicies_tenantsAndPoolsFollowTheTenantSetting(t *testing.T) {
	ctx := t.Context()
	tx := testhelper.BeginTx(t, testPool)
	mustExec(ctx, t, tx, rls.Enable())
	mustExec(ctx, t, tx, `CREATE ROLE rls_probe NOLOGIN`)
	mustExec(ctx, t, tx, `GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_probe`)
	for _, id := range []string{tenantA, tenantB} {
		mustExec(ctx, t, tx, insertTenant, id)
	}
	mustExec(ctx, t, tx, insertTenantPl, poolA, tenantA)
	mustExec(ctx, t, tx, insertTenantPl, poolA2, tenantA)
	mustExec(ctx, t, tx, insertTenantPl, poolOfB, tenantB)

	check := func(table, pool, tenant string, want ...string) {
		t.Helper()
		got := idsOf(ctx, t, tx, table, pool, tenant)
		if !slices.Equal(got, want) {
			t.Errorf("%s with pool=%q tenant=%q sees %v, want %v", table, pool, tenant, got, want)
		}
	}
	check("tenants", "", "")
	check("user_pools", "", "")
	check("user_pools", poolA, "", poolA)
	check("tenants", poolA, "")
	check("tenants", "", tenantA, tenantA)
	check("user_pools", "", tenantA, poolA, poolA2)
	check("user_pools", "", tenantB, poolOfB)
	check("user_pools", poolA, tenantA, poolA, poolA2)

	// WITH CHECK: a tenant-scoped connection creates a pool in its own tenant and in no other.
	// Last: a refused write aborts the transaction.
	mustExec(ctx, t, tx, `SET LOCAL ROLE rls_probe`)
	mustExec(ctx, t, tx, setTenant, tenantA)
	if _, err := tx.Exec(ctx, insertTenantPl, poolNew, tenantB); err == nil {
		t.Error("tenant A's connection created a pool in tenant B, want the policy to refuse it")
	}
}
