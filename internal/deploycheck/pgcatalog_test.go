package deploycheck_test

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"go.ralva.dev/identity/v3/internal/deploycheck"
	"go.ralva.dev/identity/v3/internal/testhelper"
	"go.ralva.dev/identity/v3/migrations/rls"
)

var testPool *pgxpool.Pool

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

// asRole opens a database/sql handle whose connections run as role, the way the
// command connects with the DSN of the role it checks. The handle shares one
// connection so the SET ROLE sticks.
func asRole(t *testing.T, role string) *sql.DB {
	t.Helper()
	cfg := testPool.Config().ConnConfig.Copy()
	db := stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, `SET ROLE `+role)

		return err //nolint:wrapcheck // test setup
	}))
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })

	return db
}

func exec(t *testing.T, stmt string) {
	t.Helper()
	if _, err := testPool.Exec(context.Background(), stmt); err != nil {
		t.Fatalf("%.60q: %v", stmt, err)
	}
}

// createRole creates role once; the shared database keeps it for the package.
func createRole(t *testing.T, name, attrs string) {
	t.Helper()
	var exists bool
	if err := testPool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, name).
		Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		exec(t, `CREATE ROLE `+name+` NOLOGIN `+attrs)
		exec(t, `GRANT ALL ON ALL TABLES IN SCHEMA public TO `+name)
	}
}

func multiPoolAs(t *testing.T, role string, wiring deploycheck.WiringInspector) []deploycheck.Result {
	t.Helper()

	return deploycheck.MultiPool(t.Context(), deploycheck.MultiPoolDeps{
		Catalog: deploycheck.NewPGCatalog(asRole(t, role)),
		Wiring:  wiring,
		Areas:   []rls.Area{rls.Core},
	})
}

// TestPGCatalog is serial: it changes the row-level-security state of the shared database.
//
//nolint:paralleltest // it changes the row-level-security state of the shared database
func TestPGCatalog_againstTheRealCatalog(t *testing.T) {
	createRole(t, "dc_app", "")
	createRole(t, "dc_bypass", "BYPASSRLS")

	t.Run("without the policies the gate fails", func(t *testing.T) {
		exec(t, rls.Disable())
		got := failed(multiPoolAs(t, "dc_app", strictWiring))
		if want := []string{"rls-enabled", "rls-forced", "rls-policy"}; !slices.Equal(got, want) {
			t.Errorf("failed = %v, want %v", got, want)
		}
	})
	t.Run("the script's own policies are the expected ones", func(t *testing.T) {
		exec(t, rls.Enable())
		if rs := multiPoolAs(t, "dc_app", strictWiring); len(failed(rs)) != 0 {
			t.Errorf("a database set up by rls.Enable failed the gate: %+v", rs)
		}
	})
	t.Run("the old ENABLE-only script leaves FORCE and the 042 table unprotected", func(t *testing.T) {
		exec(t, rls.Disable())
		legacy, err := os.ReadFile("../../migrations/rls/testdata/enable_v1_enable_only.sql")
		if err != nil {
			t.Fatal(err)
		}
		exec(t, string(legacy))
		want := []string{"rls-enabled", "rls-forced", "rls-policy"} // application_hosts postdates that script
		if got := failed(multiPoolAs(t, "dc_app", strictWiring)); !slices.Equal(got, want) {
			t.Errorf("failed = %v, want %v", got, want)
		}
		exec(t, rls.Enable())
	})
	t.Run("a role with BYPASSRLS fails", func(t *testing.T) {
		if got := failed(multiPoolAs(t, "dc_bypass", strictWiring)); !slices.Equal(got, []string{"role-bypassrls"}) {
			t.Errorf("failed = %v, want role-bypassrls", got)
		}
	})
	t.Run("the table owner fails", func(t *testing.T) {
		createRole(t, "dc_owner", "")
		exec(t, `ALTER TABLE users OWNER TO dc_owner`)
		t.Cleanup(func() { exec(t, `ALTER TABLE users OWNER TO `+currentOwner(t, "roles")) })
		if got := failed(multiPoolAs(t, "dc_owner", strictWiring)); !slices.Contains(got, "role-owner") {
			t.Errorf("failed = %v, want role-owner", got)
		}
	})
	t.Run("a custom policy under the same name is reported", func(t *testing.T) {
		exec(t, `DROP POLICY pool_isolation ON backup_codes`)
		exec(t, `CREATE POLICY pool_isolation ON backup_codes USING (true)`)
		t.Cleanup(func() { exec(t, rls.Enable()) })
		if got := failed(multiPoolAs(t, "dc_app", strictWiring)); !slices.Equal(got, []string{"rls-policy"}) {
			t.Errorf("failed = %v, want rls-policy", got)
		}
	})
	t.Run("another policy that opens the table is reported", func(t *testing.T) {
		exec(t, `CREATE POLICY open_door ON backup_codes USING (true)`)
		t.Cleanup(func() { exec(t, `DROP POLICY open_door ON backup_codes`) })
		if got := failed(multiPoolAs(t, "dc_app", strictWiring)); !slices.Equal(got, []string{"rls-policy"}) {
			t.Errorf("failed = %v, want rls-policy", got)
		}
	})
	t.Run("an area that is installed is checked, one that is not is skipped", func(t *testing.T) {
		cat := deploycheck.NewPGCatalog(asRole(t, "dc_app"))
		ok, err := cat.TableExists(t.Context(), "identity_schema_version")
		if err != nil || !ok {
			t.Errorf("TableExists(core version table) = %v, %v; want true", ok, err)
		}
		ok, err = cat.TableExists(t.Context(), "identity_fake_schema_version")
		if err != nil || ok {
			t.Errorf("TableExists(fake version table) = %v, %v; want false", ok, err)
		}
	})
}

func currentOwner(t *testing.T, table string) string {
	t.Helper()
	var owner string
	if err := testPool.QueryRow(
		context.Background(),
		`SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = $1 AND relnamespace = current_schema()::regnamespace`,
		table,
	).Scan(&owner); err != nil {
		t.Fatal(err)
	}

	return `"` + owner + `"`
}

// TestPGCatalog_thePlatformPair is serial: it grants a role to another in the shared database.
//
//nolint:paralleltest // it changes the grants of the shared database
func TestPGCatalog_thePlatformPair(t *testing.T) {
	createRole(t, "dc_app", "")
	createRole(t, "dc_bypass", "BYPASSRLS")
	createRole(t, "dc_plain", "")
	exec(t, rls.Enable())

	multiPool := func(app, platform string) []deploycheck.Result {
		return deploycheck.MultiPool(t.Context(), deploycheck.MultiPoolDeps{
			Catalog:  deploycheck.NewPGCatalog(asRole(t, app)),
			Platform: deploycheck.NewPGCatalog(asRole(t, platform)),
			Wiring:   strictWiring,
			Areas:    []rls.Area{rls.Core},
		})
	}

	if got := failed(multiPool("dc_app", "dc_bypass")); len(got) != 0 {
		t.Errorf("application and platform: failed = %v, want none", got)
	}
	if got := failed(multiPool("dc_app", "dc_plain")); !slices.Equal(got, []string{"platform-role"}) {
		t.Errorf("a platform role without BYPASSRLS: failed = %v, want platform-role", got)
	}
	if got := failed(multiPool("dc_app", "dc_app")); !slices.Equal(
		got, []string{"platform-role", "platform-separation"},
	) {
		t.Errorf("the same role twice: failed = %v, want platform-role and platform-separation", got)
	}

	exec(t, `GRANT dc_bypass TO dc_app`)
	t.Cleanup(func() { exec(t, `REVOKE dc_bypass FROM dc_app`) })
	if got := failed(multiPool("dc_app", "dc_bypass")); !slices.Equal(got, []string{"platform-separation"}) {
		t.Errorf("an application role that inherits the platform one: failed = %v, want platform-separation", got)
	}
}
