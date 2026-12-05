package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/auth/totp"
	"go.ralva.dev/identity/v3/internal/cryptoops"
)

const (
	outputTable outputFormat = "table"
	outputJSON  outputFormat = "json"

	// roleSigning is a key given as a private key; rolePublished one that only
	// verifies.
	roleSigning   = "signing"
	rolePublished = "published"

	// maxKeyDocument bounds a JWKS read from a file or a URL.
	maxKeyDocument = 1 << 20
	// fetchTimeout bounds one HTTP request of the crypto commands.
	fetchTimeout = 10 * time.Second
)

// outputFormat is how a crypto command prints its report.
type outputFormat string

// statusReport is the report of "crypto status".
type statusReport struct {
	// Stored counts the values in the database; empty without a DSN.
	Stored []cryptoops.Count `json:"stored"`
	// SigningKeys describes the keys the command was given.
	SigningKeys []signingKey `json:"signing_keys"`
}

// signingKey is the public description of one signing key.
type signingKey struct {
	KID       string        `json:"kid"`
	Algorithm jwt.Algorithm `json:"algorithm"`
	Role      string        `json:"role"`
}

// resealFlags are the flags of "crypto reseal".
type resealFlags struct {
	format  string
	keys    []string
	current int
	batch   int
	dryRun  bool
}

// keyFlags names the signing keys a command reads.
type keyFlags struct {
	jwks      string
	signing   []string
	published []string
}

func newCryptoCommand(opts *options) *cobra.Command {
	cmd := &cobra.Command{Use: "crypto", Short: "Inspect and move the deployment's keys and sealed data"}
	cmd.AddCommand(newCryptoStatus(opts), newCryptoReseal(opts), newCryptoPreflight())

	return cmd
}

func newCryptoStatus(opts *options) *cobra.Command {
	var (
		keys   keyFlags
		format string
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Count stored values and signing keys by scheme and key version",
		Long: "Count, per pool, the password hashes, sealed TOTP secrets, stored OAuth tokens, backup codes and\n" +
			"live token digests by scheme and key version, and describe the signing keys given. Nothing secret is\n" +
			"printed. A key version or scheme may be removed only once no count names it.\n\n" +
			"The database is read as a role row-level security does not filter. Signing keys live outside the\n" +
			"database: name them with --jwt-key, --published-key or --jwks; without a DSN only they are reported.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			output, err := parseOutput(format)
			if err != nil {
				return err
			}
			report := statusReport{Stored: []cryptoops.Count{}}
			if report.SigningKeys, err = keys.describe(cmd.Context()); err != nil {
				return err
			}
			switch {
			case opts.dsn != "":
				db, err := opts.openDB(cmd.Context())
				if err != nil {
					return err
				}
				defer func() { _ = db.Close() }()
				if report.Stored, err = cryptoops.Status(cmd.Context(), db); err != nil {
					return fmt.Errorf("status: %w", err)
				}
			case len(report.SigningKeys) == 0:
				return errNoDSN
			}

			return printStatus(cmd.OutOrStdout(), output, report)
		},
	}
	keys.register(cmd)
	registerOutput(cmd, &format)

	return cmd
}

func newCryptoReseal(opts *options) *cobra.Command {
	var f resealFlags
	cmd := &cobra.Command{
		Use:   "reseal",
		Short: "Move sealed TOTP secrets and OAuth tokens to the current key, bound to their owner",
		Long: "Reseal every stored TOTP secret and OAuth token, in every pool, under the current key version and\n" +
			"bound to its owner. Plain TOTP secrets are sealed. Every value is opened first: a missing or wrong\n" +
			"key stops the run before anything is written. Only values not yet moved are rewritten, so an\n" +
			"interrupted run resumes by being run again, and a value the service changed meanwhile is left alone.\n\n" +
			"Every running service must already hold the new key and read the bound scheme. It uses the\n" +
			"SecretBox of auth/totp; a deployment with its own SecretBox reseals with auth.TOTPSealer.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReseal(cmd, opts, f)
		},
	}
	flags := cmd.Flags()
	flags.StringArrayVar(&f.keys, "secretbox-key-file", nil,
		"<version>=<file holding the base64 AES key> (repeatable; every version in use)")
	flags.IntVar(&f.current, "secretbox-version", 0, "key version to seal with (default the highest given)")
	flags.IntVar(&f.batch, "batch", cryptoops.DefaultBatch, "rows read at a time")
	flags.BoolVar(&f.dryRun, "dry-run", false, "open every value and report what would move, writing nothing")
	registerOutput(cmd, &f.format)

	return cmd
}

// runReseal builds the keyring, runs the reseal and prints what it did, also
// when it stopped part way.
func runReseal(cmd *cobra.Command, opts *options, f resealFlags) error {
	output, err := parseOutput(f.format)
	if err != nil {
		return err
	}
	box, err := readKeyring(f.keys, f.current)
	if err != nil {
		return err
	}
	db, err := opts.openDB(cmd.Context())
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	results, runErr := cryptoops.Reseal(cmd.Context(), db,
		cryptoops.ResealOptions{Box: box, Batch: f.batch, DryRun: f.dryRun})
	if err := printReseal(cmd.OutOrStdout(), output, results); err != nil {
		return err
	}
	if runErr != nil {
		return fmt.Errorf("reseal: %w", runErr)
	}

	return nil
}

// readKeyring builds the SecretBox from "<version>=<file>" flags. The keys are
// read from files, so none appears in a process list.
func readKeyring(specs []string, current int) (*totp.SecretBox, error) {
	if len(specs) == 0 {
		return nil, errors.New("--secretbox-key-file <version>=<file> is required")
	}
	keys := make(map[int][]byte, len(specs))
	highest := 0
	for _, spec := range specs {
		number, file, ok := strings.Cut(spec, "=")
		version, err := strconv.Atoi(number)
		if !ok || err != nil || version < 1 || file == "" {
			return nil, errors.New("--secretbox-key-file: want <version>=<file>, with a positive version")
		}
		if _, dup := keys[version]; dup {
			return nil, fmt.Errorf("--secretbox-key-file: version %d given twice", version)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read key version %d: %w", version, err)
		}
		if keys[version], err = decodeKey(string(data)); err != nil {
			return nil, fmt.Errorf("key version %d: %w", version, err)
		}
		highest = max(highest, version)
	}
	if current == 0 {
		current = highest
	}
	box, err := totp.NewKeyringSecretBox(current, keys)
	if err != nil {
		return nil, fmt.Errorf("build the keyring: %w", err)
	}

	return box, nil
}

// printReseal writes the result of a reseal.
func printReseal(out io.Writer, format outputFormat, results []cryptoops.ResealResult) error {
	if format == outputJSON {
		return printJSON(out, results)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "KIND\tEXAMINED\tSTALE\tRESEALED\tCHANGED MEANWHILE")
	for _, r := range results {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\n", r.Kind, r.Examined, r.Stale, r.Resealed, r.Changed)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}

	return nil
}

// register adds the key flags to cmd.
func (k *keyFlags) register(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.StringArrayVar(&k.signing, "jwt-key", nil, "PKCS#8 PEM file of a signing key (repeatable)")
	flags.StringArrayVar(&k.published, "published-key", nil,
		"PKIX PEM file of a published, verify-only key (repeatable)")
	flags.StringVar(&k.jwks, "jwks", "", "file or http(s) URL of a JWKS whose keys are published")
}

// describe reads every key the flags name.
func (k *keyFlags) describe(ctx context.Context) ([]signingKey, error) {
	out := []signingKey{}
	for _, file := range k.signing {
		signer, err := readSigner(file)
		if err != nil {
			return nil, err
		}
		out = append(out, signingKey{KID: signer.KID(), Algorithm: signer.Algorithm(), Role: roleSigning})
	}
	var published []jwt.VerificationKey
	for _, file := range k.published {
		key, err := readPublicKey(file)
		if err != nil {
			return nil, err
		}
		published = append(published, key)
	}
	if k.jwks != "" {
		set, err := readJWKS(ctx, k.jwks)
		if err != nil {
			return nil, err
		}
		published = append(published, set...)
	}
	for _, key := range published {
		out = append(out, signingKey{KID: key.KID, Algorithm: key.Algorithm, Role: rolePublished})
	}

	return out, nil
}

// readSigner reads a private key file. The error names the file, never its
// content.
func readSigner(file string) (jwt.Signer, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return jwt.Signer{}, fmt.Errorf("read signing key: %w", err)
	}
	signer, err := jwt.ParseSignerPEM(data)
	if err != nil {
		return jwt.Signer{}, fmt.Errorf("signing key %s: %w", file, err)
	}

	return signer, nil
}

// readPublicKey reads a public key file.
func readPublicKey(file string) (jwt.VerificationKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return jwt.VerificationKey{}, fmt.Errorf("read public key: %w", err)
	}
	key, err := jwt.ParsePublicKeyPEM(data)
	if err != nil {
		return jwt.VerificationKey{}, fmt.Errorf("public key %s: %w", file, err)
	}

	return key, nil
}

// readJWKS reads the vetted keys of a JWKS from a file or a URL.
func readJWKS(ctx context.Context, source string) ([]jwt.VerificationKey, error) {
	var (
		data []byte
		err  error
	)
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		data, err = fetch(ctx, source)
	} else {
		data, err = os.ReadFile(source)
	}
	if err != nil {
		return nil, fmt.Errorf("read jwks: %w", err)
	}
	keys, err := jwt.ParseVerificationKeys(data)
	if err != nil {
		return nil, fmt.Errorf("jwks %s: %w", source, err)
	}

	return keys, nil
}

// fetch reads one document over HTTP.
func fetch(ctx context.Context, url string) ([]byte, error) {
	return request(ctx, http.MethodGet, url, "")
}

// request sends body, if any, and reads the answer, which must be a 200.
func request(ctx context.Context, method, url, body string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected status " + strconv.Itoa(resp.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxKeyDocument))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	return data, nil
}

// registerOutput adds the output format flag.
func registerOutput(cmd *cobra.Command, format *string) {
	cmd.Flags().StringVarP(format, "output", "o", string(outputTable), "output format: table or json")
}

// parseOutput reads the output format flag.
func parseOutput(value string) (outputFormat, error) {
	switch format := outputFormat(value); format {
	case outputTable, outputJSON:
		return format, nil
	default:
		return "", fmt.Errorf("--output %q: want %s or %s", value, outputTable, outputJSON)
	}
}

// printJSON writes v indented.
func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}

	return nil
}

// printStatus writes the report in the chosen format.
func printStatus(out io.Writer, format outputFormat, report statusReport) error {
	if format == outputJSON {
		return printJSON(out, report)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "KIND\tPOOL\tSCHEME\tKEY VERSION\tCOUNT")
	for _, c := range report.Stored {
		version := "-"
		if c.KeyVersion > 0 {
			version = strconv.Itoa(c.KeyVersion)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n", c.Kind, c.Pool, c.Scheme, version, c.Values)
	}
	if len(report.SigningKeys) > 0 {
		_, _ = fmt.Fprintln(w, "\nSIGNING KEY\tALGORITHM\tROLE")
		for _, key := range report.SigningKeys {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", key.KID, key.Algorithm, key.Role)
		}
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}

	return nil
}
