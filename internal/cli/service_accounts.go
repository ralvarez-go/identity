package cli

import (
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
	sapg "github.com/ralvarezdev/identity/v2/serviceaccount/postgres"
)

// defaultLegacyTTL is how long the old client id of a prefixed account stays valid.
const defaultLegacyTTL = 30 * 24 * time.Hour

func newServiceAccountsCommand(opts *options) *cobra.Command {
	cmd := &cobra.Command{Use: "service-accounts", Short: "Maintain service accounts"}
	cmd.AddCommand(newServiceAccountsPrefix(opts))

	return cmd
}

// newServiceAccountsPrefix gives the accounts of one pool that still have a legacy
// client id the pool-prefixed one, keeping the old id valid for --legacy-ttl.
func newServiceAccountsPrefix(opts *options) *cobra.Command {
	var (
		poolID string
		ttl    time.Duration
		dryRun bool
	)
	cmd := &cobra.Command{
		Use:   "prefix",
		Short: "Give a pool's legacy service-account client ids the pool prefix",
		Long: "Give every live service account of --pool that still has a client id without the pool prefix\n" +
			"the new \"<pool id>.<random>\" id, and keep the old id valid for --legacy-ttl so its owner can switch.\n" +
			"With --dry-run it only lists what it would change. Run it as a role that can write service_accounts;\n" +
			"the pool is set on every statement, so a role subject to row-level security works too.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, ok := serviceaccount.ParseClientID(poolID + ".00"); !ok {
				return fmt.Errorf("--pool %q: want a lower-case pool id (UUID)", poolID)
			}
			if opts.dsn == "" {
				return errNoDSN
			}
			pool, err := pgxpool.New(cmd.Context(), opts.dsn)
			if err != nil {
				return fmt.Errorf("connect database: %w", err)
			}
			defer pool.Close()

			svc := serviceaccount.NewService(sapg.NewStore(pool, sapg.WithRowLevelSecurity(), sapg.WithRequiredPool()))
			renamed, err := svc.PrefixAccounts(scope.WithPool(cmd.Context(), poolID), ttl, dryRun)
			if err != nil {
				return fmt.Errorf("prefix service accounts: %w", err)
			}

			return printRenamed(cmd, renamed, dryRun, ttl)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&poolID, "pool", "", "the pool whose accounts are prefixed (required)")
	flags.DurationVar(&ttl, "legacy-ttl", defaultLegacyTTL, "how long the old client id keeps working")
	flags.BoolVar(&dryRun, "dry-run", false, "list the change without writing it")

	return cmd
}

// printRenamed writes the table of moved accounts.
func printRenamed(cmd *cobra.Command, renamed []serviceaccount.Renamed, dryRun bool, ttl time.Duration) error {
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ACCOUNT\tOLD CLIENT ID\tNEW CLIENT ID")
	for _, r := range renamed {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", r.ID, r.OldClientID, r.NewClientID)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}
	if dryRun {
		cmd.Printf("dry run: %d accounts would be prefixed; nothing was written\n", len(renamed))

		return nil
	}
	cmd.Printf("%d accounts prefixed; the old client ids work for %s\n", len(renamed), ttl)

	return nil
}
