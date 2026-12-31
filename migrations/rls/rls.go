// Package rls holds optional SQL that turns on row-level security by pool, the
// database half of tenant isolation. It is not applied by identity/migrate: a
// deployment opts in, after reading the roles it must connect with (see
// enable.sql). The stores set the pool parameter the policies read when they are
// built with the row-level-security option.
//
// The SQL is organized by schema area. Core is the area of the numbered
// migrations; an opt-in slice ships its own Area with its tables and passes it
// to Enable and Disable next to Core. Every script is repeatable, and the state
// it leaves is read back from the Postgres catalog (identity validate
// --multi-pool), not from a version table.
package rls

import (
	_ "embed" // the SQL is embedded
	"slices"
	"strings"
)

// PolicyName is the name every pool-isolation policy carries. enable.sql drops
// and recreates a policy of this name on each table it protects.
const PolicyName = "pool_isolation"

// CoreName is the name of the core area.
const CoreName = "core"

// TenantPolicyName is the name of the isolation policy of the tenants table (ADR 0009).
const TenantPolicyName = "tenant_isolation"

// CommandAll is the command of a policy that applies to every statement.
const CommandAll = "ALL"

// DefaultPoolColumn is the column a policy compares to the pool setting unless
// Area.PoolColumns or Area.Isolation says otherwise.
const DefaultPoolColumn = "pool_id"

// Predicates of the isolation policies, in the form enable.sql writes them. The settings are the
// transaction-local parameters the stores set; an unset or empty one matches no row.
const (
	poolSettingExpr   = "nullif(current_setting('app.pool_id', true), '')::uuid"
	tenantSettingExpr = "nullif(current_setting('app.tenant_id', true), '')::uuid"
	// userPoolsPredicate lets a call reach its own pool by the pool setting and every pool of its
	// tenant by the tenant setting. It is the first policy that is not a single equality.
	userPoolsPredicate = "((id = " + poolSettingExpr + ") OR (tenant_id = " + tenantSettingExpr + "))"
	tenantsPredicate   = "(id = " + tenantSettingExpr + ")"
)

//go:embed enable.sql
var coreEnableSQL string

//go:embed disable.sql
var coreDisableSQL string

// Core is the area of the numbered migrations: the pool-scoped tables of the
// users, credentials, org, RBAC and audit slices.
var Core = Area{
	Name: CoreName,
	Tables: []string{
		"user_pools", "users", "accounts", "applications", "audit_events", "access_tokens",
		"refresh_tokens", "one_time_tokens", "backup_codes", "webauthn_credentials",
		"personal_access_tokens", "trusted_devices", "user_roles", "roles", "permissions",
		"service_accounts", "app_memberships", "role_permissions", "application_hosts", "tenants",
		"invitations",
	},
	EnableSQL:  coreEnableSQL,
	DisableSQL: coreDisableSQL,
	Isolation: map[string]PolicySpec{
		"user_pools": {Name: PolicyName, Command: CommandAll, Predicate: userPoolsPredicate},
		"tenants":    {Name: TenantPolicyName, Command: CommandAll, Predicate: tenantsPredicate},
	},
	ExtraPolicies: map[string][]PolicySpec{
		"application_hosts": {{Name: "host_lookup", Command: "SELECT", Predicate: "true"}},
	},
}

// PolicySpec describes a policy an area creates besides pool_isolation.
type PolicySpec struct {
	// Name is the policy's name.
	Name string
	// Command is the command it applies to: SELECT, INSERT, UPDATE, DELETE or ALL.
	Command string
	// Predicate is its USING expression, in the form the catalog prints it.
	Predicate string
}

// Area is a set of tables that share one row-level-security script: the core
// schema, or an opt-in slice. Tables lists every table EnableSQL puts a policy
// on, so a deployment check knows what to expect without parsing the script.
type Area struct {
	// ExtraPolicies lists, per table, the policies besides pool_isolation that
	// EnableSQL creates on purpose. A deployment check accepts exactly these and
	// reports any other policy.
	ExtraPolicies map[string][]PolicySpec
	// Isolation names, for a table whose isolation policy is not the equality of its pool_id
	// column to the pool setting, the policy it carries instead. A deployment check reads it.
	Isolation map[string]PolicySpec
	// PoolColumns names, for a table whose policy compares a column other than
	// pool_id, that column (user_pools compares its own id). A deployment check
	// reads it to know what the policy should say.
	PoolColumns map[string]string
	// Name is the area's name: "core", or the slice name the version table
	// identity_<name>_schema_version is derived from.
	Name string
	// EnableSQL enables, forces and creates the policy of every table in Tables.
	// It must be repeatable.
	EnableSQL string
	// DisableSQL undoes EnableSQL and is safe to run when it never ran.
	DisableSQL string
	// Tables are the tables EnableSQL protects.
	Tables []string
}

// IsolationPolicy returns the policy that isolates table: the one declared in Isolation, or
// pool_isolation comparing the table's pool column to the pool setting.
func (a Area) IsolationPolicy(table string) PolicySpec {
	if spec, ok := a.Isolation[table]; ok {
		return spec
	}

	return PolicySpec{
		Name:      PolicyName,
		Command:   CommandAll,
		Predicate: "(" + a.PoolColumn(table) + " = " + poolSettingExpr + ")",
	}
}

// PoolColumn returns the column the policy of table compares to the pool.
func (a Area) PoolColumn(table string) string {
	if col, ok := a.PoolColumns[table]; ok {
		return col
	}

	return DefaultPoolColumn
}

// Enable returns the SQL that enables and forces row-level security on the
// tables of areas and creates their pool_isolation policy. With no area it is
// the core's. Run it after migrate up, as the table owner; it is repeatable.
func Enable(areas ...Area) string {
	return join(areas, func(a Area) string { return a.EnableSQL })
}

// Disable returns the SQL that drops the policies of areas and turns
// row-level security, and FORCE, off. With no area it is the core's. It is safe
// to run when Enable was never applied.
func Disable(areas ...Area) string {
	return join(areas, func(a Area) string { return a.DisableSQL })
}

// TableNames returns the tables of areas, in order, for a check that compares
// them with the catalog. With no area it is the core's.
func TableNames(areas ...Area) []string {
	areas = orCore(areas)
	var out []string
	for _, a := range areas {
		out = append(out, a.Tables...)
	}

	return slices.Clone(out)
}

func join(areas []Area, sql func(Area) string) string {
	areas = orCore(areas)
	var b strings.Builder
	for _, a := range areas {
		b.WriteString(sql(a))
		b.WriteString("\n")
	}

	return b.String()
}

func orCore(areas []Area) []Area {
	if len(areas) == 0 {
		return []Area{Core}
	}

	return areas
}
