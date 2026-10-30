package cli_test

import (
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
)

func TestServiceAccountsPrefix_requiresAPool(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "service-accounts", "prefix", "--dsn", "postgres://invalid"); err == nil {
		t.Error("prefix without --pool passed")
	}
	if _, err := run(
		t,
		"service-accounts",
		"prefix",
		"--pool",
		"not-a-uuid",
		"--dsn",
		"postgres://invalid",
	); err == nil {
		t.Error("prefix with a malformed pool passed")
	}
}

//nolint:paralleltest // it starts a database
func TestServiceAccountsPrefix_movesLegacyIds(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ctx := t.Context()
	if _, err = pool.Exec(ctx, `INSERT INTO service_accounts (client_id, name, app_id, secret_hash, pool_id)
	   VALUES ('sa_legacy01', 'old', $1::text::uuid, 'h', $2::text::uuid)`,
		scope.DefaultApplicationID, scope.DefaultPoolID); err != nil {
		t.Fatal(err)
	}
	dsn := pool.Config().ConnString()

	out, err := run(t, "service-accounts", "prefix", "--pool", scope.DefaultPoolID, "--dry-run", "--dsn", dsn)
	if err != nil || !strings.Contains(out, "sa_legacy01") || !strings.Contains(out, "dry run") {
		t.Fatalf("dry run: err = %v, out:\n%s", err, out)
	}
	var clientID string
	if err = pool.QueryRow(ctx, `SELECT client_id FROM service_accounts`).
		Scan(&clientID); err != nil ||
		clientID != "sa_legacy01" {
		t.Fatalf("a dry run changed the account: %q, %v", clientID, err)
	}

	out, err = run(t, "service-accounts", "prefix", "--pool", scope.DefaultPoolID, "--legacy-ttl", "48h", "--dsn", dsn)
	if err != nil || !strings.Contains(out, "sa_legacy01") {
		t.Fatalf("prefix: err = %v, out:\n%s", err, out)
	}
	var legacy string
	if err = pool.QueryRow(ctx, `SELECT client_id, legacy_client_id FROM service_accounts`).
		Scan(&clientID, &legacy); err != nil {
		t.Fatal(err)
	}
	if _, ok := serviceaccount.ParseClientID(clientID); !ok || legacy != "sa_legacy01" {
		t.Errorf("after prefix client_id = %q, legacy = %q; want a prefixed id and the old one kept", clientID, legacy)
	}
}
