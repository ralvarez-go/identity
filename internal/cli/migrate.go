package cli

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/ralvarezdev/identity/v2/migrate"
)

func newMigrateCommand(opts *options) *cobra.Command {
	cmd := &cobra.Command{Use: "migrate", Short: "Apply or inspect the identity schema"}
	cmd.AddCommand(newMigrateUp(opts), newMigrateStatus(opts), newMigrateDown(opts))

	return cmd
}

func newMigrateUp(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "up",
		Short: "Apply the pending core and slice migrations",
		RunE: func(cmd *cobra.Command, _ []string) error {
			slices, err := opts.slicesFS()
			if err != nil {
				return err
			}
			db, err := opts.openDB(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			if err := migrate.Up(cmd.Context(), db, slices...); err != nil {
				return fmt.Errorf("apply migrations: %w", err)
			}
			cmd.Println("migrations applied")

			return nil
		},
	}
}

func newMigrateStatus(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Print the applied version and migration count per segment",
		RunE: func(cmd *cobra.Command, _ []string) error {
			slices, err := opts.slicesFS()
			if err != nil {
				return err
			}
			db, err := opts.openDB(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			segments, err := migrate.Status(cmd.Context(), db, slices...)
			if err != nil {
				return fmt.Errorf("read migration status: %w", err)
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "SEGMENT\tTABLE\tVERSION\tMIGRATIONS")
			for _, s := range segments {
				fmt.Fprintf(w, "%s\t%s\t%d\t%d\n", s.Name, s.TableName, s.Version, len(s.Migrations))
			}

			return w.Flush()
		},
	}
}

func newMigrateDown(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "down",
		Short: "Roll back the last core migration (slices are forward-only)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(strings.Join(opts.slices, "")) != "" {
				return errors.New("slices are forward-only: roll one back with goose against its own table")
			}
			db, err := opts.openDB(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			if err := migrate.Down(cmd.Context(), db); err != nil {
				return fmt.Errorf("roll back the core migration: %w", err)
			}
			cmd.Println("core migration rolled back")

			return nil
		},
	}
}
