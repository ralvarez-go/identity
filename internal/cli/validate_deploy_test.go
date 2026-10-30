package cli_test

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/migrations/rls"
	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	loginPassword = "login-pass"
	appLogin      = "cli_app"
	platformLogin = "cli_platform"
	plainLogin    = "cli_plain"
)

func writeMapping(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func mappingDoc(code, pool string) string {
	return fmt.Sprintf(`{"hosts": [{"host": "app.example.com", "app_id": %q, "code": %q, "pool_id": %q}]}`,
		scope.DefaultApplicationID, code, pool)
}

func TestValidate_mappingNeedsAPlatformDSN(t *testing.T) {
	t.Setenv("IDENTITY_PLATFORM_DSN", "")
	out, err := run(t, "validate", "--mapping", writeMapping(t, mappingDoc("default", scope.DefaultPoolID)))
	if err == nil || !strings.Contains(out, "platform-dsn") {
		t.Errorf("err = %v, out = %q; want a failure that asks for --platform-dsn", err, out)
	}
}

func TestValidate_mappingFileProblemsFail(t *testing.T) {
	t.Parallel()
	for name, path := range map[string]string{
		"missing file": filepath.Join(t.TempDir(), "nope.json"),
		"bad format":   writeMapping(t, `{"hosts": [{"host": "a.example.com", "app": "x"}]}`),
		"no hosts":     writeMapping(t, `{"hosts": []}`),
	} {
		out, err := run(t, "validate", "--mapping", path, "--platform-dsn", "postgres://invalid")
		if err == nil || !strings.Contains(out, "mapping") {
			t.Errorf("%s: err = %v, out = %q; want the mapping line to fail", name, err, out)
		}
	}
}

func TestValidate_multiPoolNeedsTheApplicationDSN(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "validate", "--multi-pool", "--keys-only"); err == nil {
		t.Error("--multi-pool with --keys-only passed; it reads the database")
	}
}

// loginDSN returns the container's DSN for a role with a password.
func loginDSN(t *testing.T, pool *pgxpool.Pool, role string) string {
	t.Helper()
	u, err := url.Parse(pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, loginPassword)

	return u.String()
}

// TestValidate_deployGatesAgainstADatabase drives the real command against a
// migrated Postgres: the application role passes only once the policies are on
// and forced, a superuser never passes, and the mapping is checked with the
// platform role.
//
//nolint:paralleltest // it starts a database and shares its roles across the steps
func TestValidate_deployGatesAgainstADatabase(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ctx := t.Context()
	for _, stmt := range []string{
		`CREATE ROLE ` + appLogin + ` LOGIN PASSWORD '` + loginPassword + `'`,
		`CREATE ROLE ` + platformLogin + ` LOGIN PASSWORD '` + loginPassword + `' BYPASSRLS`,
		`CREATE ROLE ` + plainLogin + ` LOGIN PASSWORD '` + loginPassword + `'`,
		`GRANT ALL ON ALL TABLES IN SCHEMA public TO ` + appLogin + `, ` + platformLogin + `, ` + plainLogin,
	} {
		if _, err = pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%.50q: %v", stmt, err)
		}
	}
	appDSN, platformDSN := loginDSN(t, pool, appLogin), loginDSN(t, pool, platformLogin)
	plainDSN := loginDSN(t, pool, plainLogin)

	t.Run("policies off: the gate fails", func(t *testing.T) {
		out, err := run(t, "validate", "--multi-pool", "--dsn", appDSN)
		if err == nil || !strings.Contains(out, "rls-enabled") {
			t.Errorf("err = %v, out:\n%s\nwant rls-enabled to fail", err, out)
		}
	})

	if _, err = pool.Exec(ctx, rls.Enable()); err != nil {
		t.Fatal(err)
	}

	t.Run("policies on, application role: the gate passes", func(t *testing.T) {
		out, err := run(t, "validate", "--multi-pool", "--dsn", appDSN)
		if err != nil {
			t.Fatalf("err = %v, out:\n%s", err, out)
		}
		for _, want := range []string{"rls-forced", "role-bypassrls", "wiring", "skipped", "configuration valid"} {
			if !strings.Contains(out, want) {
				t.Errorf("out missing %q:\n%s", want, out)
			}
		}
	})
	t.Run("policies on, both roles: the platform pair passes", func(t *testing.T) {
		out, err := run(t, "validate", "--multi-pool", "--dsn", appDSN, "--platform-dsn", platformDSN)
		if err != nil {
			t.Fatalf("err = %v, out:\n%s", err, out)
		}
		for _, want := range []string{"platform-role", "platform-separation", "platform-privilege"} {
			if !strings.Contains(out, want) {
				t.Errorf("out missing %q:\n%s", want, out)
			}
		}
	})
	t.Run("a platform DSN that does not bypass fails", func(t *testing.T) {
		out, err := run(t, "validate", "--multi-pool", "--dsn", appDSN, "--platform-dsn", plainDSN)
		if err == nil || !strings.Contains(out, "platform-role") {
			t.Errorf("err = %v, out:\n%s\nwant platform-role to fail", err, out)
		}
	})
	t.Run("the same DSN twice fails the separation", func(t *testing.T) {
		out, err := run(t, "validate", "--multi-pool", "--dsn", appDSN, "--platform-dsn", appDSN)
		if err == nil || !strings.Contains(out, "platform-separation") {
			t.Errorf("err = %v, out:\n%s\nwant platform-separation to fail", err, out)
		}
	})
	t.Run("the superuser DSN never passes", func(t *testing.T) {
		out, err := run(t, "validate", "--multi-pool", "--dsn", pool.Config().ConnString())
		if err == nil || !strings.Contains(out, "role-bypassrls") {
			t.Errorf("err = %v, out:\n%s\nwant role-bypassrls to fail", err, out)
		}
	})
	t.Run("a mapping that matches the rows passes", func(t *testing.T) {
		out, err := run(t, "validate", "--mapping",
			writeMapping(t, mappingDoc("default", scope.DefaultPoolID)), "--platform-dsn", platformDSN)
		if err != nil || !strings.Contains(out, "1 hosts match") {
			t.Errorf("err = %v, out:\n%s", err, out)
		}
	})
	t.Run("a mapping with a wrong code fails and names the host", func(t *testing.T) {
		out, err := run(t, "validate", "--mapping",
			writeMapping(t, mappingDoc("other", scope.DefaultPoolID)), "--platform-dsn", platformDSN)
		if err == nil || !strings.Contains(out, "app.example.com") || !strings.Contains(out, "code differs") {
			t.Errorf("err = %v, out:\n%s", err, out)
		}
	})
	t.Run("the application role cannot read the rows: the mapping fails closed", func(t *testing.T) {
		out, err := run(t, "validate", "--mapping",
			writeMapping(t, mappingDoc("default", scope.DefaultPoolID)), "--platform-dsn", appDSN)
		if err == nil || !strings.Contains(out, "not found") {
			t.Errorf("err = %v, out:\n%s\nwant the row to be invisible to the application role", err, out)
		}
	})
}
