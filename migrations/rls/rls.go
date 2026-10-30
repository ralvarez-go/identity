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

// DefaultPoolColumn is the column a policy compares to the pool setting unless
// Area.PoolColumns says otherwise.
const DefaultPoolColumn = "pool_id"

//go:embed enable.sql
var coreEnableSQL string

//go:embed disable.sql
var coreDisableSQL string

// Core is the area of the numbered migrations: the pool-scoped tables of the
// users, credentials, tenancy, RBAC and audit slices.
var Core = Area{
	Name: CoreName,
	Tables: []string{
		"user_pools", "users", "accounts", "applications", "audit_events", "access_tokens",
		"refresh_tokens", "one_time_tokens", "backup_codes", "webauthn_credentials",
		"personal_access_tokens", "trusted_devices", "user_roles", "roles", "permissions",
		"service_accounts", "app_memberships", "role_permissions", "application_hosts",
	},
	EnableSQL:   coreEnableSQL,
	DisableSQL:  coreDisableSQL,
	PoolColumns: map[string]string{"user_pools": "id"},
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
