package deploycheck

import (
	"context"
	"database/sql"
	_ "embed" // the catalog queries are embedded
	"fmt"
)

//go:embed sql/tables.sql
var tablesSQL string

//go:embed sql/policies.sql
var policiesSQL string

//go:embed sql/role.sql
var roleSQL string

//go:embed sql/table_exists.sql
var tableExistsSQL string

//go:embed sql/is_member.sql
var isMemberSQL string

// querier is the part of *sql.DB the catalog reads through.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// PGCatalog reads the Postgres catalog as the connecting role.
type PGCatalog struct {
	db querier
}

// NewPGCatalog returns a Catalog over db, which must connect as the role the
// application runs as.
func NewPGCatalog(db querier) *PGCatalog {
	return &PGCatalog{db: db}
}

// Tables implements TableReader.
func (c *PGCatalog) Tables(ctx context.Context, names []string) ([]TableState, error) {
	rows, err := c.db.QueryContext(ctx, tablesSQL, names)
	if err != nil {
		return nil, fmt.Errorf("deploycheck: read tables: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]TableState, 0, len(names))
	for rows.Next() {
		var st TableState
		if err = rows.Scan(
			&st.Name, &st.Exists, &st.Enabled, &st.Forced, &st.OwnedByRole, &st.CanSelect, &st.CanDelete,
		); err != nil {
			return nil, fmt.Errorf("deploycheck: scan table: %w", err)
		}
		out = append(out, st)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("deploycheck: read tables: %w", err)
	}

	return out, nil
}

// Policies implements PolicyReader.
func (c *PGCatalog) Policies(ctx context.Context, tables []string) ([]PolicyState, error) {
	rows, err := c.db.QueryContext(ctx, policiesSQL, tables)
	if err != nil {
		return nil, fmt.Errorf("deploycheck: read policies: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []PolicyState
	for rows.Next() {
		var p PolicyState
		if err = rows.Scan(&p.Table, &p.Name, &p.Command, &p.Permissive, &p.Using, &p.WithCheck); err != nil {
			return nil, fmt.Errorf("deploycheck: scan policy: %w", err)
		}
		out = append(out, p)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("deploycheck: read policies: %w", err)
	}

	return out, nil
}

// Role implements RoleReader.
func (c *PGCatalog) Role(ctx context.Context) (RoleState, error) {
	var r RoleState
	if err := c.db.QueryRowContext(ctx, roleSQL).Scan(&r.Name, &r.Superuser, &r.BypassRLS); err != nil {
		return RoleState{}, fmt.Errorf("deploycheck: read role: %w", err)
	}

	return r, nil
}

// TableExists implements TableExistenceReader.
func (c *PGCatalog) TableExists(ctx context.Context, name string) (bool, error) {
	var ok bool
	if err := c.db.QueryRowContext(ctx, tableExistsSQL, name).Scan(&ok); err != nil {
		return false, fmt.Errorf("deploycheck: look up table %s: %w", name, err)
	}

	return ok, nil
}

// IsMember implements MembershipReader.
func (c *PGCatalog) IsMember(ctx context.Context, member, role string) (bool, error) {
	var ok bool
	if err := c.db.QueryRowContext(ctx, isMemberSQL, member, role).Scan(&ok); err != nil {
		return false, fmt.Errorf("deploycheck: compare %s with %s: %w", member, role, err)
	}

	return ok, nil
}
