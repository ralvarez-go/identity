package deploycheck_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/deploycheck"
	"github.com/ralvarezdev/identity/v2/migrations/rls"
)

const (
	fakeTable        = "fake_slice_things"
	appRole          = "app"
	platformRoleName = "platform"
	auditTableName   = "audit_events"
	poolPolicyUsing  = "(pool_id = (NULLIF(current_setting('app.pool_id'::text, true), ''::text))::uuid)"
	poolPolicyOnID   = "(id = (NULLIF(current_setting('app.pool_id'::text, true), ''::text))::uuid)"
	coreVersionTable = "identity_schema_version"
	fakeVersionTable = "identity_fake_schema_version"
)

var fakeArea = rls.Area{Name: "fake", Tables: []string{fakeTable}}

// strictWiring is a multi-pool service that refuses a call with no pool or application.
var strictWiring = fakeWiring{state: deploycheck.WiringState{
	Known: true, MultiPool: true, StoreRequiresPool: true, UsersRequirePool: true, IssuerRequiresApplication: true,
}}

// fakeCatalog is a database in the state a test describes. Every table of the
// areas starts enabled, forced and with the expected policy, read by a plain role.
type fakeCatalog struct {
	err       error
	memberErr error
	tables    map[string]deploycheck.TableState
	policies  map[string][]deploycheck.PolicyState
	installed map[string]bool
	role      deploycheck.RoleState
	isMember  bool
}

// fakeWiring is the service graph a test reports.
type fakeWiring struct {
	err   error
	state deploycheck.WiringState
}

func newCatalog(areas ...rls.Area) *fakeCatalog {
	c := &fakeCatalog{
		tables:    map[string]deploycheck.TableState{},
		policies:  map[string][]deploycheck.PolicyState{},
		installed: map[string]bool{coreVersionTable: true},
		role:      deploycheck.RoleState{Name: appRole},
	}
	for _, a := range areas {
		for _, table := range a.Tables {
			c.tables[table] = deploycheck.TableState{
				Name:      table,
				Exists:    true,
				Enabled:   true,
				Forced:    true,
				CanSelect: true,
			}
			iso := a.IsolationPolicy(table)
			c.policies[table] = []deploycheck.PolicyState{{
				Table: table, Name: iso.Name, Command: iso.Command, Permissive: true,
				Using: iso.Predicate, WithCheck: iso.Predicate,
			}}
			for _, extra := range a.ExtraPolicies[table] {
				c.policies[table] = append(c.policies[table], deploycheck.PolicyState{
					Table: table, Name: extra.Name, Command: extra.Command, Permissive: true, Using: extra.Predicate,
				})
			}
		}
	}

	return c
}

func (c *fakeCatalog) Tables(_ context.Context, names []string) ([]deploycheck.TableState, error) {
	if c.err != nil {
		return nil, c.err
	}
	out := make([]deploycheck.TableState, 0, len(names))
	for _, n := range names {
		st, ok := c.tables[n]
		if !ok {
			st = deploycheck.TableState{Name: n}
		}
		out = append(out, st)
	}

	return out, nil
}

func (c *fakeCatalog) Policies(_ context.Context, names []string) ([]deploycheck.PolicyState, error) {
	if c.err != nil {
		return nil, c.err
	}
	var out []deploycheck.PolicyState
	for _, n := range names {
		out = append(out, c.policies[n]...)
	}

	return out, nil
}

func (c *fakeCatalog) Role(context.Context) (deploycheck.RoleState, error) {
	return c.role, c.err
}

func (c *fakeCatalog) IsMember(context.Context, string, string) (bool, error) {
	return c.isMember, c.memberErr
}

func (c *fakeCatalog) TableExists(_ context.Context, name string) (bool, error) {
	return c.installed[name], c.err
}

func (c *fakeCatalog) set(table string, mutate func(*deploycheck.TableState)) {
	st := c.tables[table]
	mutate(&st)
	c.tables[table] = st
}

func (w fakeWiring) Wiring(context.Context) (deploycheck.WiringState, error) {
	return w.state, w.err
}

func run(t *testing.T, cat *fakeCatalog, w deploycheck.WiringInspector, areas ...rls.Area) []deploycheck.Result {
	t.Helper()
	if len(areas) == 0 {
		areas = []rls.Area{rls.Core}
	}

	return deploycheck.MultiPool(t.Context(), deploycheck.MultiPoolDeps{Catalog: cat, Wiring: w, Areas: areas})
}

func failed(rs []deploycheck.Result) []string {
	var out []string
	for _, r := range rs {
		if r.Status == deploycheck.StatusFailed {
			out = append(out, r.Name)
		}
	}
	slices.Sort(out)

	return out
}

func find(t *testing.T, rs []deploycheck.Result, name string) deploycheck.Result {
	t.Helper()
	for _, r := range rs {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no result named %q in %+v", name, rs)

	return deploycheck.Result{}
}

func TestMultiPool_aCorrectDeploymentPasses(t *testing.T) {
	t.Parallel()
	rs := run(t, newCatalog(rls.Core), strictWiring)
	if f := failed(rs); len(f) != 0 {
		t.Errorf("failed = %v in %+v, want none", f, rs)
	}
}

func TestMultiPool_RLSOffFails(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	cat.set("users", func(s *deploycheck.TableState) { s.Enabled, s.Forced = false, false })
	rs := run(t, cat, strictWiring)
	if got := failed(rs); !slices.Equal(got, []string{"rls-enabled", "rls-forced"}) {
		t.Errorf("failed = %v, want rls-enabled and rls-forced", got)
	}
	if d := find(t, rs, "rls-enabled").Detail; !strings.Contains(d, "users") {
		t.Errorf("detail %q does not name the table", d)
	}
}

func TestMultiPool_EnableWithoutForceFails(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	cat.set("accounts", func(s *deploycheck.TableState) { s.Forced = false })
	rs := run(t, cat, strictWiring)
	if got := failed(rs); !slices.Equal(got, []string{"rls-forced"}) {
		t.Errorf("failed = %v, want only rls-forced", got)
	}
}

func TestMultiPool_missingTableFails(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	delete(cat.tables, "roles")
	rs := run(t, cat, strictWiring)
	if !slices.Contains(failed(rs), "rls-enabled") {
		t.Errorf("failed = %v, want rls-enabled for a table that does not exist", failed(rs))
	}
}

func TestMultiPool_OwnerRoleFails(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	cat.set("users", func(s *deploycheck.TableState) { s.OwnedByRole = true })
	if got := failed(run(t, cat, strictWiring)); !slices.Equal(got, []string{"role-owner"}) {
		t.Errorf("failed = %v, want role-owner", got)
	}
}

func TestMultiPool_BypassRLSRoleFails(t *testing.T) {
	t.Parallel()
	for name, role := range map[string]deploycheck.RoleState{
		"bypassrls": {Name: appRole, BypassRLS: true},
		"superuser": {Name: appRole, Superuser: true},
	} {
		cat := newCatalog(rls.Core)
		cat.role = role
		if got := failed(run(t, cat, strictWiring)); !slices.Equal(got, []string{"role-bypassrls"}) {
			t.Errorf("%s: failed = %v, want role-bypassrls", name, got)
		}
	}
}

func TestMultiPool_aRoleThatCannotReadAnythingProvesNothing(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	cat.set("users", func(s *deploycheck.TableState) { s.CanSelect = false })
	if got := failed(run(t, cat, strictWiring)); !slices.Equal(got, []string{"role-privilege"}) {
		t.Errorf("failed = %v, want role-privilege", got)
	}
}

func TestMultiPool_policyProblemsFail(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*fakeCatalog){
		"no policy": func(c *fakeCatalog) { delete(c.policies, "users") },
		"a policy of that name that opens everything": func(c *fakeCatalog) {
			p := c.policies["users"][0]
			p.Using, p.WithCheck = "true", "true"
			c.policies["users"] = []deploycheck.PolicyState{p}
		},
		"a policy of that name for one command": func(c *fakeCatalog) {
			c.policies["users"][0].Command = "SELECT"
		},
		"an extra permissive policy": func(c *fakeCatalog) {
			c.policies["users"] = append(c.policies["users"], deploycheck.PolicyState{
				Table: "users", Name: "open", Command: "ALL", Permissive: true, Using: "true",
			})
		},
	} {
		cat := newCatalog(rls.Core)
		mutate(cat)
		if got := failed(run(t, cat, strictWiring)); !slices.Equal(got, []string{"rls-policy"}) {
			t.Errorf("%s: failed = %v, want rls-policy", name, got)
		}
	}
}

// TestMultiPool_theCoreExpectsTheTenantPolicies: user_pools is isolated by its own id or by its tenant, and
// tenants by its id against the tenant setting; the pool-column equality of the other tables is wrong for them.
func TestMultiPool_theCoreExpectsTheTenantPolicies(t *testing.T) {
	t.Parallel()
	if rs := run(t, newCatalog(rls.Core), strictWiring); len(failed(rs)) != 0 {
		t.Fatalf("baseline failed: %+v", rs)
	}
	for name, mutate := range map[string]func(*fakeCatalog){
		"user_pools with only the pool equality": func(c *fakeCatalog) {
			p := c.policies["user_pools"][0]
			p.Using, p.WithCheck = poolPolicyOnID, poolPolicyOnID
			c.policies["user_pools"] = []deploycheck.PolicyState{p}
		},
		"user_pools on pool_id, which it does not have": func(c *fakeCatalog) {
			p := c.policies["user_pools"][0]
			p.Using, p.WithCheck = poolPolicyUsing, poolPolicyUsing
			c.policies["user_pools"] = []deploycheck.PolicyState{p}
		},
		"tenants with the pool setting": func(c *fakeCatalog) {
			p := c.policies["tenants"][0]
			p.Using, p.WithCheck = poolPolicyOnID, poolPolicyOnID
			c.policies["tenants"] = []deploycheck.PolicyState{p}
		},
		"tenants under the pool policy's name": func(c *fakeCatalog) {
			c.policies["tenants"][0].Name = rls.PolicyName
		},
		"tenants with no policy": func(c *fakeCatalog) { delete(c.policies, "tenants") },
	} {
		c := newCatalog(rls.Core)
		mutate(c)
		if got := failed(run(t, c, strictWiring)); !slices.Equal(got, []string{"rls-policy"}) {
			t.Errorf("%s: failed = %v, want rls-policy", name, got)
		}
	}
}

func TestMultiPool_wiring(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*deploycheck.WiringState){
		"issuer not strict":       func(s *deploycheck.WiringState) { s.IssuerRequiresApplication = false },
		"auth store no pool":      func(s *deploycheck.WiringState) { s.StoreRequiresPool = false },
		"user store without pool": func(s *deploycheck.WiringState) { s.UsersRequirePool = false },
	} {
		w := strictWiring
		mutate(&w.state)
		rs := run(t, newCatalog(rls.Core), w)
		if got := failed(rs); !slices.Equal(got, []string{"wiring"}) {
			t.Errorf("%s: failed = %v, want wiring", name, got)
		}
	}
}

// TestMultiPool_theStockCommandCannotSeeTheWiring: the CLI has no service graph;
// it says so instead of passing or failing on a guess.
func TestMultiPool_theStockCommandCannotSeeTheWiring(t *testing.T) {
	t.Parallel()
	rs := run(t, newCatalog(rls.Core), deploycheck.UnknownWiring{})
	if got := find(t, rs, "wiring"); got.Status != deploycheck.StatusSkipped {
		t.Errorf("wiring = %+v, want skipped", got)
	}
	if f := failed(rs); len(f) != 0 {
		t.Errorf("failed = %v, want none", f)
	}
}

func TestMultiPool_aSinglePoolInstanceIsNotFlagged(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	cat.tables = map[string]deploycheck.TableState{} // no row-level security anywhere
	cat.role.Superuser = true
	w := fakeWiring{state: deploycheck.WiringState{Known: true, MultiPool: false}}
	rs := run(t, cat, w)
	if len(failed(rs)) != 0 {
		t.Errorf("failed = %v, want none for a single-pool instance", failed(rs))
	}
	if got := find(t, rs, "multi-pool"); got.Status != deploycheck.StatusSkipped {
		t.Errorf("multi-pool = %+v, want skipped", got)
	}
}

// TestMultiPool_anOptInAreaAddsItsTables: the list is the installed areas, not a
// fixed number. A fake area stands in for a future slice.
func TestMultiPool_anOptInAreaAddsItsTables(t *testing.T) {
	t.Parallel()
	areas := []rls.Area{rls.Core, fakeArea}

	t.Run("not installed: not checked", func(t *testing.T) {
		t.Parallel()
		cat := newCatalog(rls.Core) // no fake table, no version table
		if rs := run(t, cat, strictWiring, areas...); len(failed(rs)) != 0 {
			t.Errorf("failed = %v, want none for an area that is not installed", failed(rs))
		}
	})
	t.Run("installed and protected", func(t *testing.T) {
		t.Parallel()
		cat := newCatalog(rls.Core, fakeArea)
		cat.installed[fakeVersionTable] = true
		if rs := run(t, cat, strictWiring, areas...); len(failed(rs)) != 0 {
			t.Errorf("failed = %+v, want none", failed(rs))
		}
	})
	t.Run("installed without a policy", func(t *testing.T) {
		t.Parallel()
		cat := newCatalog(rls.Core, fakeArea)
		cat.installed[fakeVersionTable] = true
		delete(cat.policies, fakeTable)
		cat.set(fakeTable, func(s *deploycheck.TableState) { s.Enabled, s.Forced = false, false })
		rs := run(t, cat, strictWiring, areas...)
		if got := failed(rs); !slices.Equal(got, []string{"rls-enabled", "rls-forced", "rls-policy"}) {
			t.Errorf("failed = %v, want the three table checks", got)
		}
		if d := find(t, rs, "rls-policy").Detail; !strings.Contains(d, fakeTable) {
			t.Errorf("detail %q does not name %s", d, fakeTable)
		}
	})
}

func TestMultiPool_theCoreSchemaMustBeInstalled(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	cat.installed = map[string]bool{}
	if got := failed(run(t, cat, strictWiring)); !slices.Contains(got, "areas") {
		t.Errorf("failed = %v, want areas", got)
	}
}

func TestMultiPool_aCatalogErrorFailsClosed(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	cat.err = errors.New("connection reset")
	if len(failed(run(t, cat, strictWiring))) == 0 {
		t.Error("an unreadable catalog passed; it must fail")
	}
}

func TestMultiPool_aWiringErrorFailsClosed(t *testing.T) {
	t.Parallel()
	rs := run(t, newCatalog(rls.Core), fakeWiring{err: errors.New("no service")})
	if got := failed(rs); !slices.Equal(got, []string{"wiring"}) {
		t.Errorf("failed = %v, want wiring", got)
	}
}

// TestMultiPool_theAreasOwnExtraPolicyIsAccepted: application_hosts carries host_lookup on
// purpose; the same policy with a wider command or predicate is not the declared one.
func TestMultiPool_theAreasOwnExtraPolicyIsAccepted(t *testing.T) {
	t.Parallel()
	cat := newCatalog(rls.Core)
	if rs := run(t, cat, strictWiring); len(failed(rs)) != 0 {
		t.Fatalf("the declared host_lookup policy failed the gate: %+v", rs)
	}
	for name, mutate := range map[string]func(*deploycheck.PolicyState){
		"a wider command":    func(p *deploycheck.PolicyState) { p.Command = "ALL" },
		"another predicate":  func(p *deploycheck.PolicyState) { p.Using = "(pool_id IS NOT NULL)" },
		"a restrictive kind": func(p *deploycheck.PolicyState) { p.Permissive = false },
	} {
		c := newCatalog(rls.Core)
		mutate(&c.policies["application_hosts"][1])
		if got := failed(run(t, c, strictWiring)); !slices.Equal(got, []string{"rls-policy"}) {
			t.Errorf("%s: failed = %v, want rls-policy", name, got)
		}
	}
	c := newCatalog(rls.Core)
	c.policies["users"] = append(c.policies["users"], deploycheck.PolicyState{
		Table: "users", Name: "host_lookup", Command: "SELECT", Permissive: true, Using: "true",
	})
	if got := failed(run(t, c, strictWiring)); !slices.Equal(got, []string{"rls-policy"}) {
		t.Errorf("host_lookup on another table: failed = %v, want rls-policy", got)
	}
}

// newPlatformCatalog is the platform role: it bypasses the policies, can read the tables it
// administers and can delete from the audit trail it prunes.
func newPlatformCatalog() *fakeCatalog {
	c := newCatalog(rls.Core)
	c.role = deploycheck.RoleState{Name: platformRoleName, BypassRLS: true}
	c.set(auditTableName, func(s *deploycheck.TableState) { s.CanSelect, s.CanDelete = true, true })

	return c
}

// runWithPlatform runs the gate with the two credentials.
func runWithPlatform(
	t *testing.T, app, platform *fakeCatalog, w deploycheck.WiringInspector,
) []deploycheck.Result {
	t.Helper()

	return deploycheck.MultiPool(t.Context(), deploycheck.MultiPoolDeps{
		Catalog: app, Wiring: w, Areas: []rls.Area{rls.Core}, Platform: platform,
	})
}

func TestMultiPool_thePlatformRoleIsChecked(t *testing.T) {
	t.Parallel()
	if got := failed(runWithPlatform(t, newCatalog(rls.Core), newPlatformCatalog(), strictWiring)); len(got) != 0 {
		t.Errorf("failed = %v, want none", got)
	}
}

func TestMultiPool_aPlatformRoleThatDoesNotBypassFails(t *testing.T) {
	t.Parallel()
	platform := newPlatformCatalog()
	platform.role = deploycheck.RoleState{Name: platformRoleName}
	if got := failed(runWithPlatform(t, newCatalog(rls.Core), platform, strictWiring)); !slices.Equal(
		got, []string{"platform-role"},
	) {
		t.Errorf("failed = %v, want platform-role", got)
	}
}

func TestMultiPool_theApplicationRoleCannotBeThePlatformRole(t *testing.T) {
	t.Parallel()
	for name, platform := range map[string]*fakeCatalog{
		"the same role": func() *fakeCatalog {
			c := newPlatformCatalog()
			c.role.Name = appRole

			return c
		}(),
		"a role the application inherits": func() *fakeCatalog {
			c := newPlatformCatalog()
			c.isMember = true

			return c
		}(),
	} {
		if got := failed(runWithPlatform(t, newCatalog(rls.Core), platform, strictWiring)); !slices.Equal(
			got, []string{"platform-separation"},
		) {
			t.Errorf("%s: failed = %v, want platform-separation", name, got)
		}
	}
}

func TestMultiPool_thePlatformRoleMustReachItsTables(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*fakeCatalog){
		"cannot prune the audit trail": func(c *fakeCatalog) {
			c.set(auditTableName, func(s *deploycheck.TableState) { s.CanDelete = false })
		},
		"cannot read the pools": func(c *fakeCatalog) {
			c.set("user_pools", func(s *deploycheck.TableState) { s.CanSelect = false })
		},
	} {
		platform := newPlatformCatalog()
		mutate(platform)
		if got := failed(runWithPlatform(t, newCatalog(rls.Core), platform, strictWiring)); !slices.Equal(
			got, []string{"platform-privilege"},
		) {
			t.Errorf("%s: failed = %v, want platform-privilege", name, got)
		}
	}
}

func TestMultiPool_withoutAPlatformDSNThePlatformChecksAreSkipped(t *testing.T) {
	t.Parallel()
	result := find(t, run(t, newCatalog(rls.Core), strictWiring), "platform-role")
	if result.Status != deploycheck.StatusSkipped || !strings.Contains(result.Detail, "platform-dsn") {
		t.Errorf("platform-role = %+v, want a skip that asks for --platform-dsn", result)
	}
}
