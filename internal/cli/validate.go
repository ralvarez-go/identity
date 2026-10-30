package cli

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"text/tabwriter"

	"github.com/pressly/goose/v3"
	"github.com/spf13/cobra"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/jwt"
	"github.com/ralvarezdev/identity/v2/auth/totp"
	"github.com/ralvarezdev/identity/v2/migrate"
)

// Check statuses in the validate report, the names of the two database checks
// and the size of the report it builds.
const (
	checkOK       = "ok"
	checkFailed   = "failed"
	checkSkipped  = "skipped"
	databaseCheck = "database"
	schemaCheck   = "schema"
	checksCap     = 16
	// maxPendingShown is how many pending migration names the report lists
	// before it switches to a count, so the table stays readable on a fresh
	// database.
	maxPendingShown = 3
)

// validateOptions holds the flags of the validate subcommand. The DSN and the
// slices come from the root command, as they do for migrate.
type validateOptions struct {
	jwtKey      string
	secretbox   string
	pepper      string
	ceremonyKey string
	mapping     string
	platformDSN string
	keysOnly    bool
	multiPool   bool
}

// validationCheck is one line of the validate report.
type validationCheck struct {
	name   string
	status string
	detail string
}

// newValidateCommand builds the configuration check. It validates the wiring a
// deployment can check from outside the process (the database, the schema and
// the key material) without constructing a service: the ports a service needs
// are the deployment's composition, not the library's.
func newValidateCommand(opts *options) *cobra.Command {
	v := &validateOptions{}
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Check the database, the schema and the key material a deployment needs",
		Long: "Check the database, the schema and the key material a deployment needs.\n\n" +
			"The service graph itself belongs to the deployment: it is composed from ports\n" +
			"this command does not know, so validate covers what is checked from outside it.\n" +
			"Every check runs and the report names the ones that failed.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runValidate(cmd, opts, v)
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&v.keysOnly, "keys-only", false,
		"check only the key material (no DSN needed)")
	flags.StringVar(&v.jwtKey, "jwt-key", "",
		"path to the Ed25519 PKCS#8 PEM that signs access tokens")
	flags.StringVar(&v.secretbox, "secretbox-key", "",
		"base64 16, 24 or 32-byte AES key of the TOTP SecretBox")
	flags.StringVar(&v.pepper, "pepper", "",
		"base64 backup-code pepper, at least 32 bytes")
	flags.StringVar(&v.ceremonyKey, "ceremony-key", "",
		"base64 WebAuthn ceremony signing key, at least 32 bytes")
	flags.BoolVar(&v.multiPool, "multi-pool", false,
		"check the multi-pool gate through --dsn, which must be the application role: "+
			"row-level security enabled and forced, the role neither owner nor BYPASSRLS")
	flags.StringVar(&v.mapping, "mapping", "",
		"path to the host mapping JSON; each host's application is read with --platform-dsn")
	flags.StringVar(&v.platformDSN, "platform-dsn", os.Getenv("IDENTITY_PLATFORM_DSN"),
		"Postgres DSN of the platform role: it reads the application rows for --mapping and is "+
			"checked by --multi-pool (default $IDENTITY_PLATFORM_DSN)")

	return cmd
}

// runValidate runs every configured check, prints the report and fails when one
// of them failed.
func runValidate(cmd *cobra.Command, opts *options, v *validateOptions) error {
	ctx := cmd.Context()
	// A run that only checks a mapping reads through the platform DSN and needs no --dsn.
	useDB := !v.keysOnly && (opts.dsn != "" || v.mapping == "")
	if useDB && opts.dsn == "" {
		return errors.New("a Postgres DSN is required (--dsn or IDENTITY_DSN); use --keys-only to skip it")
	}
	if v.multiPool && !useDB {
		return errors.New("--multi-pool reads the database as the application role: pass --dsn and not --keys-only")
	}

	checks := make([]validationCheck, 0, checksCap)
	var failed []string
	add := func(c validationCheck) {
		checks = append(checks, c)
		if c.status == checkFailed {
			failed = append(failed, c.name)
		}
	}

	if v.jwtKey != "" {
		add(checkJWTKey(v.jwtKey))
	}
	if v.secretbox != "" {
		add(checkSecretBoxKey(v.secretbox))
	}
	if v.pepper != "" {
		add(checkSecretKey("pepper", v.pepper))
	}
	if v.ceremonyKey != "" {
		add(checkSecretKey("ceremony-key", v.ceremonyKey))
	}
	if useDB {
		if db, err := openValidateDB(ctx, opts.dsn, add); err == nil {
			defer func() { _ = db.Close() }()
			add(checkMigrations(ctx, db, opts))
			if v.multiPool {
				addMultiPoolChecks(ctx, db, v.platformDSN, add)
			}
		}
	}
	if v.mapping != "" {
		add(checkMapping(ctx, v))
	}
	if len(checks) == 0 {
		return errors.New(
			"nothing to validate: pass --jwt-key, --secretbox-key, --pepper, --ceremony-key, --multi-pool or --mapping",
		)
	}
	if err := printChecks(cmd, checks); err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("validation failed: %s", strings.Join(failed, ", "))
	}
	cmd.Println("configuration valid")

	return nil
}

// openValidateDB connects to the DSN and records the outcome as a check. It
// returns an error on failure so the report still prints instead of aborting on
// the first problem.
func openValidateDB(
	ctx context.Context,
	dsn string,
	add func(validationCheck),
) (*sql.DB, error) {
	db, err := connect(ctx, dsn)
	if err != nil {
		add(validationCheck{name: databaseCheck, status: checkFailed, detail: err.Error()})
		add(validationCheck{name: schemaCheck, status: checkSkipped, detail: "needs the database"})

		return nil, err
	}
	add(validationCheck{name: databaseCheck, status: checkOK, detail: "connected"})

	return db, nil
}

// checkMigrations reports whether every segment's schema is at the version the
// binary carries.
func checkMigrations(ctx context.Context, db *sql.DB, opts *options) validationCheck {
	slices, err := opts.slicesFS()
	if err != nil {
		return validationCheck{name: schemaCheck, status: checkFailed, detail: err.Error()}
	}
	segments, err := migrate.Status(ctx, db, slices...)
	if err != nil {
		return validationCheck{name: schemaCheck, status: checkFailed, detail: err.Error()}
	}

	var pending []string
	total, applied := 0, 0
	for _, segment := range segments {
		for _, m := range segment.Migrations {
			total++
			if m.State == goose.StateApplied {
				applied++
				continue
			}
			pendingName := segment.Name
			if m.Source != nil {
				pendingName += "/" + path.Base(m.Source.Path)
			}
			pending = append(pending, pendingName)
		}
	}
	detail := fmt.Sprintf("%d/%d applied", applied, total)
	if len(pending) > 0 {
		return validationCheck{
			name:   schemaCheck,
			status: checkFailed,
			detail: fmt.Sprintf("%s; pending: %s", detail, summarizePending(pending)),
		}
	}

	return validationCheck{name: schemaCheck, status: checkOK, detail: detail}
}

// summarizePending joins the pending migration names, capping the list.
func summarizePending(pending []string) string {
	if len(pending) <= maxPendingShown {
		return strings.Join(pending, ", ")
	}
	rest := len(pending) - maxPendingShown

	return fmt.Sprintf("%s and %d more", strings.Join(pending[:maxPendingShown], ", "), rest)
}

// checkJWTKey parses the access-token signing key and reports its key id.
func checkJWTKey(file string) validationCheck {
	const name = "jwt-key"
	data, err := os.ReadFile(file)
	if err != nil {
		return validationCheck{name: name, status: checkFailed, detail: err.Error()}
	}
	key, err := jwt.ParsePrivateKeyPEM(data)
	if err != nil {
		return validationCheck{name: name, status: checkFailed, detail: err.Error()}
	}

	return validationCheck{name: name, status: checkOK, detail: "kid=" + key.KID}
}

// checkSecretBoxKey builds the TOTP SecretBox and seals and opens a probe, so a
// key that has the right size but is unusable still fails here.
func checkSecretBoxKey(value string) validationCheck {
	const name = "secretbox-key"
	raw, err := decodeKey(value)
	if err != nil {
		return validationCheck{name: name, status: checkFailed, detail: err.Error()}
	}
	box, err := totp.NewSecretBox(raw)
	if err != nil {
		return validationCheck{name: name, status: checkFailed, detail: err.Error()}
	}
	const probe = "identity-validate"
	sealed, err := box.Seal(probe)
	if err != nil {
		return validationCheck{name: name, status: checkFailed, detail: "seal: " + err.Error()}
	}
	if opened, err := box.Open(sealed); err != nil || opened != probe {
		return validationCheck{
			name:   name,
			status: checkFailed,
			detail: "seal/open round trip failed",
		}
	}

	return validationCheck{
		name:   name,
		status: checkOK,
		detail: fmt.Sprintf("%d-byte key, round trip ok", len(raw)),
	}
}

// checkSecretKey checks a key the deployment only hashes with (the backup-code
// pepper and the ceremony signing key) against the port's minimum.
func checkSecretKey(name, value string) validationCheck {
	raw, err := decodeKey(value)
	if err != nil {
		return validationCheck{name: name, status: checkFailed, detail: err.Error()}
	}
	if len(raw) < auth.MinSecretKeyBytes {
		return validationCheck{
			name:   name,
			status: checkFailed,
			detail: fmt.Sprintf("%d bytes, want at least %d", len(raw), auth.MinSecretKeyBytes),
		}
	}

	return validationCheck{name: name, status: checkOK, detail: fmt.Sprintf("%d-byte key", len(raw))}
}

// decodeKey reads a base64 key, tolerating the surrounding whitespace a secret
// file or an environment variable often carries.
func decodeKey(value string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("base64: %w", err)
	}

	return raw, nil
}

// printChecks writes the report table.
func printChecks(cmd *cobra.Command, checks []validationCheck) error {
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "CHECK\tSTATUS\tDETAIL")
	for _, c := range checks {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", c.name, c.status, c.detail)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}

	return nil
}
