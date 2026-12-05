// Package cli implements the identity command: migrate, keys, crypto, validate, service-accounts and
// audit. ensure-admin is not one of them: it needs a full service, so each deployment runs
// identity.Service.EnsureRootAdmin at start-up instead (ADR 0010).
package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"go.ralva.dev/identity/v3/migrate"
)

// errNoDSN is returned by a command that needs the database and was given no DSN.
var errNoDSN = errors.New("a Postgres DSN is required (--dsn or IDENTITY_DSN)")

// options holds the flags shared by the migrate subcommands.
type options struct {
	dsn    string
	slices []string
}

// Execute runs the command with ctx, which main cancels on a signal.
func Execute(ctx context.Context) error {
	if err := NewRootCommand().ExecuteContext(ctx); err != nil { //nolint:contextcheck // cobra carries the context in the command
		return fmt.Errorf("run command: %w", err)
	}

	return nil
}

// NewRootCommand builds the identity command. It is a constructor rather than a
// package-level command so a test can execute it with its own arguments.
func NewRootCommand() *cobra.Command {
	opts := &options{}
	cmd := &cobra.Command{
		Use:           "identity",
		Short:         "Migrate the identity schema, check a deployment, generate its keys and run its audits",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.PersistentFlags().StringVar(&opts.dsn, "dsn", os.Getenv("IDENTITY_DSN"),
		"Postgres DSN (default $IDENTITY_DSN)")
	cmd.PersistentFlags().StringArrayVar(&opts.slices, "slice", nil,
		"optional schema slice as name=dir (repeatable; the dir holds the goose files)")
	cmd.AddCommand(
		newMigrateCommand(opts), newKeysCommand(), newValidateCommand(opts), newServiceAccountsCommand(opts),
		newAuditCommand(opts), newCryptoCommand(opts),
	)

	return cmd
}

// openDB connects to the DSN the flags carry.
func (o *options) openDB(ctx context.Context) (*sql.DB, error) {
	if o.dsn == "" {
		return nil, errNoDSN
	}

	return connect(ctx, o.dsn)
}

// connect opens dsn and pings it, so a bad DSN or an unreachable server fails
// here instead of on the first query.
func connect(ctx context.Context, dsn string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()

		return nil, fmt.Errorf("connect database: %w", err)
	}

	return db, nil
}

// slices resolves the --slice flags into migrate.Slice values. Each is
// name=dir; a slice with dependencies is the library API's job.
func (o *options) slicesFS() ([]migrate.Slice, error) {
	out := make([]migrate.Slice, 0, len(o.slices))
	for _, spec := range o.slices {
		name, dir, ok := strings.Cut(spec, "=")
		if !ok || name == "" || dir == "" {
			return nil, fmt.Errorf("--slice %q: want name=dir", spec)
		}
		out = append(out, migrate.Slice{FS: os.DirFS(dir), Name: name})
	}

	return out, nil
}
