package deploycheck

import (
	"context"
	"fmt"
	"strings"

	"github.com/ralvarezdev/identity/v2/migrate"
	"github.com/ralvarezdev/identity/v2/migrations/rls"
)

// Names of the checks in the report.
const (
	checkMultiPool          = "multi-pool"
	checkAreas              = "areas"
	checkEnabled            = "rls-enabled"
	checkForced             = "rls-forced"
	checkPolicy             = "rls-policy"
	checkOwner              = "role-owner"
	checkBypass             = "role-bypassrls"
	checkPrivilege          = "role-privilege"
	checkWiring             = "wiring"
	checkPlatformRole       = "platform-role"
	checkPlatformSeparation = "platform-separation"
	checkPlatformPrivilege  = "platform-privilege"
	maxNamesShown           = 5
	versionTableFmt         = "identity_%s_schema_version"
	// auditTable is the trail the platform role prunes.
	auditTable = "audit_events"
)

// platformTables are the tables a platform role must always reach: the tenant and pool rows it
// administers, and the audit trail it prunes.
var platformTables = []string{"tenants", "user_pools", auditTable}

// WiringState is what the service graph reports about its multi-pool strictness.
// Known is false when nobody could inspect it.
type WiringState struct {
	// Known is true when the state below was read from a real service graph.
	Known bool
	// MultiPool is Config.MultiPool.
	MultiPool bool
	// StoreRequiresPool is the auth store's WithRequiredPool.
	StoreRequiresPool bool
	// UsersRequirePool is the user store's WithRequiredPool.
	UsersRequirePool bool
	// IssuerRequiresApplication is the issuer's RequireApplication.
	IssuerRequiresApplication bool
}

// WiringInspector reports the strictness of the service graph. The graph belongs
// to the deployment, so only a deployment that embeds the check can implement it.
type WiringInspector interface {
	Wiring(ctx context.Context) (WiringState, error)
}

// UnknownWiring is the inspector of the stock command, which composes no service.
type UnknownWiring struct{}

// MultiPoolDeps are the ports MultiPool reads.
type MultiPoolDeps struct {
	Catalog Catalog
	Wiring  WiringInspector
	// Platform is the catalog read through the platform DSN. Nil skips the platform checks, which
	// is what a deployment that passes no platform DSN gets; PlatformErr is why it could not be
	// built, and turns them into a failure instead of a skip.
	Platform    Catalog
	PlatformErr error
	// Areas are the schema areas that may be installed, core first.
	Areas []rls.Area
}

// Wiring reports an uninspectable graph.
func (UnknownWiring) Wiring(context.Context) (WiringState, error) { return WiringState{}, nil }

// MultiPool runs the multi-pool gate and returns one result per check. It fails
// closed: a catalog or wiring it cannot read is a failure, not a pass.
func MultiPool(ctx context.Context, d MultiPoolDeps) []Result {
	wiring, err := d.Wiring.Wiring(ctx)
	if err != nil {
		return []Result{{Name: checkWiring, Status: StatusFailed, Detail: err.Error()}}
	}
	if wiring.Known && !wiring.MultiPool {
		return []Result{
			{Name: checkMultiPool, Status: StatusSkipped, Detail: "single-pool instance: nothing to enforce"},
		}
	}

	installed, results := installedAreas(ctx, d)
	if len(installed) > 0 {
		tables := rls.TableNames(installed...)
		results = append(results, tableChecks(ctx, d.Catalog, installed, tables)...)
		results = append(results, platformChecks(ctx, d)...)
	}

	return append(results, wiringCheck(wiring))
}

// installedAreas detects the areas whose version table exists. The core must be
// installed; an opt-in area that is not is not checked.
func installedAreas(ctx context.Context, d MultiPoolDeps) (areas []rls.Area, results []Result) {
	var names []string
	for _, a := range d.Areas {
		table := versionTable(a)
		ok, err := d.Catalog.TableExists(ctx, table)
		switch {
		case err != nil:
			return nil, []Result{
				{Name: checkAreas, Status: StatusFailed, Detail: fmt.Sprintf("read %s: %v", table, err)},
			}
		case ok:
			areas = append(areas, a)
			names = append(names, a.Name)
		case a.Name == rls.CoreName:
			return nil, []Result{
				{
					Name:   checkAreas,
					Status: StatusFailed,
					Detail: "the core schema is not installed (" + table + " is missing)",
				},
			}
		}
	}

	return areas, []Result{{Name: checkAreas, Status: StatusOK, Detail: "installed: " + strings.Join(names, ", ")}}
}

// versionTable is the goose version table an area records its history in.
func versionTable(a rls.Area) string {
	if a.Name == rls.CoreName {
		return migrate.TableName
	}

	return fmt.Sprintf(versionTableFmt, a.Name)
}

// tableChecks reads the tables, policies and role and reports what is wrong.
func tableChecks(ctx context.Context, cat Catalog, areas []rls.Area, tables []string) []Result {
	states, err := cat.Tables(ctx, tables)
	if err != nil {
		return []Result{{Name: checkEnabled, Status: StatusFailed, Detail: "read the catalog: " + err.Error()}}
	}
	policies, err := cat.Policies(ctx, tables)
	if err != nil {
		return []Result{{Name: checkPolicy, Status: StatusFailed, Detail: "read the policies: " + err.Error()}}
	}
	role, err := cat.Role(ctx)
	if err != nil {
		return []Result{{Name: checkBypass, Status: StatusFailed, Detail: "read the role: " + err.Error()}}
	}

	var notEnabled, notForced, owned, unreadable []string
	for _, st := range states {
		switch {
		case !st.Exists:
			notEnabled = append(notEnabled, st.Name+" (missing)")
			notForced = append(notForced, st.Name+" (missing)")
			continue
		case !st.Enabled:
			notEnabled = append(notEnabled, st.Name)
		}
		if !st.Forced {
			notForced = append(notForced, st.Name)
		}
		if st.OwnedByRole {
			owned = append(owned, st.Name)
		}
		if !st.CanSelect {
			unreadable = append(unreadable, st.Name)
		}
	}

	return []Result{
		verdict(
			checkEnabled,
			notEnabled,
			"row-level security is not enabled on",
			fmt.Sprintf("%d tables enabled", len(tables)),
		),
		verdict(checkForced, notForced, "FORCE ROW LEVEL SECURITY is not set on", "every table forced"),
		verdict(
			checkPolicy,
			policyProblems(areas, tables, policies),
			"policy problems:",
			"pool_isolation present and as expected",
		),
		verdict(checkOwner, owned, "the connecting role owns", "the role owns no protected table"),
		roleVerdict(role),
		verdict(
			checkPrivilege,
			unreadable,
			"the connecting role cannot SELECT from",
			"the role can read every protected table",
		),
	}
}

// verdict is a failed result naming the offenders, or an ok result.
func verdict(name string, offenders []string, failure, ok string) Result {
	if len(offenders) == 0 {
		return Result{Name: name, Status: StatusOK, Detail: ok}
	}

	return Result{Name: name, Status: StatusFailed, Detail: failure + " " + summarize(offenders)}
}

// summarize lists the first names and counts the rest.
func summarize(names []string) string {
	if len(names) <= maxNamesShown {
		return strings.Join(names, ", ")
	}

	return fmt.Sprintf("%s and %d more", strings.Join(names[:maxNamesShown], ", "), len(names)-maxNamesShown)
}

func roleVerdict(role RoleState) Result {
	switch {
	case role.Superuser:
		return Result{
			Name:   checkBypass,
			Status: StatusFailed,
			Detail: role.Name + " is a superuser, which skips every policy",
		}
	case role.BypassRLS:
		return Result{
			Name:   checkBypass,
			Status: StatusFailed,
			Detail: role.Name + " has BYPASSRLS, which skips every policy",
		}
	}

	return Result{Name: checkBypass, Status: StatusOK, Detail: role.Name + " is subject to the policies"}
}

// platformChecks reads the platform credential: it must bypass the policies, be a different role
// from the application one, and be able to do the work the platform jobs do.
func platformChecks(ctx context.Context, d MultiPoolDeps) []Result {
	switch {
	case d.PlatformErr != nil:
		return []Result{{
			Name: checkPlatformRole, Status: StatusFailed,
			Detail: "read the platform catalog: " + d.PlatformErr.Error(),
		}}
	case d.Platform == nil:
		return []Result{{
			Name: checkPlatformRole, Status: StatusSkipped,
			Detail: "no --platform-dsn (or IDENTITY_PLATFORM_DSN): the platform role is not checked",
		}}
	}

	app, err := d.Catalog.Role(ctx)
	if err != nil {
		return []Result{{
			Name: checkPlatformSeparation, Status: StatusFailed,
			Detail: "read the application role: " + err.Error(),
		}}
	}
	platform, err := d.Platform.Role(ctx)
	if err != nil {
		return []Result{{
			Name: checkPlatformRole, Status: StatusFailed,
			Detail: "read the platform role: " + err.Error(),
		}}
	}

	return []Result{
		platformRoleVerdict(platform),
		separationVerdict(ctx, d.Platform, app, platform),
		platformPrivilegeVerdict(ctx, d.Platform),
	}
}

// platformRoleVerdict proves the platform role bypasses the policies; a role that does not is the
// quiet failure the guide warns about: a retention job that deletes nothing and reports zero.
func platformRoleVerdict(role RoleState) Result {
	if role.Superuser || role.BypassRLS {
		return Result{
			Name: checkPlatformRole, Status: StatusOK,
			Detail: role.Name + " bypasses the policies",
		}
	}

	return Result{
		Name: checkPlatformRole, Status: StatusFailed,
		Detail: role.Name + " is subject to the policies: a cross-tenant job would affect no row",
	}
}

// separationVerdict proves the application role cannot reach the platform role: the same role, or
// a membership that a SET ROLE would use, is the isolation one statement away.
func separationVerdict(ctx context.Context, cat Catalog, app, platform RoleState) Result {
	if app.Name == platform.Name {
		return Result{
			Name: checkPlatformSeparation, Status: StatusFailed,
			Detail: "the application role and the platform role are the same (" + app.Name + ")",
		}
	}
	member, err := cat.IsMember(ctx, app.Name, platform.Name)
	if err != nil {
		return Result{Name: checkPlatformSeparation, Status: StatusFailed, Detail: err.Error()}
	}
	if member {
		return Result{
			Name: checkPlatformSeparation, Status: StatusFailed,
			Detail: app.Name + " inherits " + platform.Name +
				" (pg_has_role): the application role could SET ROLE into it",
		}
	}

	return Result{
		Name: checkPlatformSeparation, Status: StatusOK,
		Detail: app.Name + " cannot act as " + platform.Name,
	}
}

// platformPrivilegeVerdict proves the platform role can read the rows it administers and delete
// from the audit trail it prunes. BYPASSRLS skips the policies, not the grants.
func platformPrivilegeVerdict(ctx context.Context, cat Catalog) Result {
	states, err := cat.Tables(ctx, platformTables)
	if err != nil {
		return Result{
			Name: checkPlatformPrivilege, Status: StatusFailed,
			Detail: "read the platform tables: " + err.Error(),
		}
	}
	var unreadable, undeletable []string
	for _, st := range states {
		switch {
		case !st.Exists:
			unreadable = append(unreadable, st.Name+" (missing)")
			continue
		case !st.CanSelect:
			unreadable = append(unreadable, st.Name)
		}
		if st.Name == auditTable && !st.CanDelete {
			undeletable = append(undeletable, st.Name)
		}
	}
	if len(unreadable) > 0 {
		return Result{
			Name: checkPlatformPrivilege, Status: StatusFailed,
			Detail: "the platform role cannot SELECT from " + summarize(unreadable),
		}
	}
	if len(undeletable) > 0 {
		return Result{
			Name: checkPlatformPrivilege, Status: StatusFailed,
			Detail: "the platform role cannot DELETE from " + summarize(undeletable) +
				": the audit prune would delete nothing",
		}
	}

	return Result{
		Name: checkPlatformPrivilege, Status: StatusOK,
		Detail: "the platform role reads the administration tables and can prune the audit trail",
	}
}

// wiringCheck reports the strictness of the service graph, or that it cannot be
// seen from here.
func wiringCheck(w WiringState) Result {
	if !w.Known {
		return Result{
			Name:   checkWiring,
			Status: StatusSkipped,
			Detail: "the service graph is not visible from this command; identity.New refuses a non-strict graph when Config.MultiPool is on",
		}
	}
	var missing []string
	if !w.StoreRequiresPool {
		missing = append(missing, "the auth store needs WithRequiredPool()")
	}
	if !w.UsersRequirePool {
		missing = append(missing, "the user store needs WithRequiredPool()")
	}
	if !w.IssuerRequiresApplication {
		missing = append(missing, "the issuer needs RequireApplication()")
	}
	if len(missing) > 0 {
		return Result{Name: checkWiring, Status: StatusFailed, Detail: strings.Join(missing, "; ")}
	}

	return Result{
		Name:   checkWiring,
		Status: StatusOK,
		Detail: "stores require the pool and the issuer requires the application",
	}
}
