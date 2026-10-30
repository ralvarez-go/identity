// Package deploycheck holds the deploy-time gates of identity validate: the
// checks a deployment runs against its database and its mapping before it
// serves traffic. It reads the Postgres catalog and the application rows through
// small ports, so the command stays glue and a test substitutes the database.
package deploycheck

import "context"

const (
	// StatusOK means the check passed.
	StatusOK Status = "ok"
	// StatusFailed means the check found a problem, or could not run: a gate
	// that cannot read its evidence fails closed.
	StatusFailed Status = "failed"
	// StatusSkipped means the check does not apply, or cannot be made from here.
	StatusSkipped Status = "skipped"
)

// Status is the outcome of one check.
type Status string

// Result is one line of the validate report.
type Result struct {
	Name   string
	Status Status
	Detail string
}

// TableState is what the catalog says about one protected table, from the point
// of view of the connecting role.
type TableState struct {
	Name string
	// Exists is false when the catalog has no such table.
	Exists bool
	// Enabled is pg_class.relrowsecurity.
	Enabled bool
	// Forced is pg_class.relforcerowsecurity.
	Forced bool
	// OwnedByRole is true when the connecting role is the table's owner or
	// inherits the owner's privileges, so it would skip the policy but for FORCE.
	OwnedByRole bool
	// CanSelect is has_table_privilege(role, table, 'SELECT').
	CanSelect bool
	// CanDelete is has_table_privilege(role, table, 'DELETE').
	CanDelete bool
}

// PolicyState is one row of pg_policies.
type PolicyState struct {
	Table string
	Name  string
	// Command is the policy's command: ALL, SELECT, INSERT, UPDATE or DELETE.
	Command string
	// Using and WithCheck are the deparsed expressions.
	Using     string
	WithCheck string
	// Permissive is false for a restrictive policy.
	Permissive bool
}

// RoleState is the connecting role.
type RoleState struct {
	Name      string
	Superuser bool
	BypassRLS bool
}

// TableReader reads the row-level-security flags of tables.
type TableReader interface {
	// Tables returns one state per name, in order; a missing table has Exists false.
	Tables(ctx context.Context, names []string) ([]TableState, error)
}

// PolicyReader reads every policy on tables.
type PolicyReader interface {
	Policies(ctx context.Context, tables []string) ([]PolicyState, error)
}

// RoleReader reads the connecting role.
type RoleReader interface {
	Role(ctx context.Context) (RoleState, error)
}

// MembershipReader says whether one role inherits another, which is how an application role would
// reach the platform role with a SET ROLE.
type MembershipReader interface {
	// IsMember reports pg_has_role(member, role, 'USAGE').
	IsMember(ctx context.Context, member, role string) (bool, error)
}

// TableExistenceReader says whether a table exists, which is how an installed
// schema area is detected: by its goose version table.
type TableExistenceReader interface {
	TableExists(ctx context.Context, name string) (bool, error)
}

// Catalog is the part of the Postgres catalog the multi-pool gate reads. The
// PGCatalog adapter implements it over database/sql.
//
//nolint:interfacebloat // a pure aggregation of the five narrow readers above
type Catalog interface {
	TableReader
	PolicyReader
	RoleReader
	MembershipReader
	TableExistenceReader
}
