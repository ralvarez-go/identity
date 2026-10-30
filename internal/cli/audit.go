package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ralvarezdev/identity/v2/internal/deploycheck"
	"github.com/ralvarezdev/identity/v2/migrate"
)

// auditNull is how a NULL cell is rendered, so it is not mistaken for an empty string.
const auditNull = "NULL"

// errNotPlatform is returned by an audit whose DSN connects as a role the policies apply to: a
// filtered read would report a clean result that only means the rows were hidden.
var errNotPlatform = errors.New(
	"the audit needs a superuser or a role with BYPASSRLS: under the policies it would report what it cannot see",
)

// newAuditCommand groups the read-only audits a migration waits on. They compose no service: they
// run one query each over the DSN, as the platform role, and print what it returns.
func newAuditCommand(opts *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Run the read-only audits a migration waits on",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	cmd.AddCommand(
		newAuditRunnable(opts, migrate.AuditCodeShape,
			"List the pools and applications whose code breaks the shape the Go side requires",
			"List the pools and applications whose code is not 1-63 characters of a-z, 0-9 and '-',\n"+
				"without a leading or trailing '-'. A deleted application keeps its code with ':<id>'\n"+
				"appended, which is stripped before the check. It is the check to run before applying\n"+
				"migration 053, which adds the CHECK: after it, the database refuses those rows."),
		newAuditRunnable(opts, migrate.AuditTenantQuota,
			"List the tenants that already hold more live rows than their ceilings allow",
			"List every live tenant whose live pools or applications pass the ceiling its own row\n"+
				"declares, with the live count and the ceiling. A deleted pool, application or tenant is\n"+
				"not counted and the exempt root tenant is left out, as the quota guards count. An empty\n"+
				"result means no ceiling needs raising."),
	)

	return cmd
}

// newAuditRunnable builds one audit subcommand: name is the embedded query, short and long are its
// documentation.
func newAuditRunnable(opts *options, name, short, long string) *cobra.Command {
	return &cobra.Command{
		Use:   strings.ReplaceAll(name, "_", "-"),
		Short: short,
		Long: "Run as the platform role (a superuser or a role with BYPASSRLS); the application role is\n" +
			"refused, because the policies would hide the rows the audit exists to find.\n\n" + long,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAudit(cmd.Context(), cmd, opts, name)
		},
	}
}

// runAudit opens the DSN as the platform role, refuses a role the policies apply to, runs the named
// audit and prints its rows.
func runAudit(ctx context.Context, cmd *cobra.Command, opts *options, name string) error {
	query, err := migrate.AuditQuery(name)
	if err != nil {
		return fmt.Errorf("resolve the audit: %w", err)
	}
	if opts.dsn == "" {
		return errNoDSN
	}
	db, err := connect(ctx, opts.dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	role, err := deploycheck.NewPGCatalog(db).Role(ctx)
	if err != nil {
		return fmt.Errorf("read the connecting role: %w", err)
	}
	if !role.Superuser && !role.BypassRLS {
		return fmt.Errorf("--dsn connects as %q: %w", role.Name, errNotPlatform)
	}

	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("run the audit: %w", err)
	}
	defer func() { _ = rows.Close() }()

	return printAuditRows(cmd, rows)
}

// printAuditRows writes the header and the rows the audit returned, then how many there were. The
// columns come from the result, so a new audit needs no printer of its own.
func printAuditRows(cmd *cobra.Command, rows *sql.Rows) error {
	cols, err := rows.ColumnTypes()
	if err != nil {
		return fmt.Errorf("read the audit columns: %w", err)
	}
	header := make([]string, len(cols))
	for i, col := range cols {
		header[i] = strings.ToUpper(col.Name())
	}
	values := make([]any, len(cols))
	targets := make([]any, len(cols))
	for i := range values {
		targets[i] = &values[i]
	}

	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, strings.Join(header, "\t"))
	listed := 0
	for rows.Next() {
		if err = rows.Scan(targets...); err != nil {
			return fmt.Errorf("scan the audit: %w", err)
		}
		line := make([]string, len(values))
		for i, value := range values {
			line[i] = auditCell(value)
		}
		_, _ = fmt.Fprintln(w, strings.Join(line, "\t"))
		listed++
	}
	if err = rows.Err(); err != nil {
		return fmt.Errorf("read the audit: %w", err)
	}
	if err = w.Flush(); err != nil {
		return fmt.Errorf("write the audit: %w", err)
	}
	if _, err = fmt.Fprintf(cmd.OutOrStdout(), "%d row(s)\n", listed); err != nil {
		return fmt.Errorf("write the count: %w", err)
	}

	return nil
}

// auditCell renders one scanned value: the driver hands back []byte for the text and numeric
// columns, and a NULL is worth telling apart from an empty string.
func auditCell(value any) string {
	switch typed := value.(type) {
	case nil:
		return auditNull
	case []byte:
		return string(typed)
	case bool:
		return strconv.FormatBool(typed)
	case time.Time:
		return typed.UTC().Format(time.RFC3339)
	default:
		return fmt.Sprint(typed)
	}
}
