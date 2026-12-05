package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/internal/keyrotation"
)

// errNotReady is returned when a consumer is not ready for the new algorithm.
var errNotReady = errors.New("preflight failed: do not switch the issuer")

// preflightFlags are the flags of "crypto preflight".
type preflightFlags struct {
	dir       string
	key       string
	algorithm string
	format    string
	consumers []string
}

// consumerResult is the preflight of one consumer.
type consumerResult struct {
	Consumer string `json:"consumer"`
	Problem  string `json:"problem,omitempty"`
	Ready    bool   `json:"ready"`
}

func newCryptoPreflight() *cobra.Command {
	var f preflightFlags
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Check that every consumer accepts a new algorithm before the issuer switches to it",
		Long: "Ask each consumer, at the URL where it serves jwt.PreflightHandler, whether it accepts the new\n" +
			"algorithm, and fail if one does not or cannot be asked. List every consumer: one left out is not\n" +
			"checked.\n\n" +
			"With --dir (a key directory at the published stage) or --jwt-key, a test token signed with the new\n" +
			"key is sent, which also proves the consumer has read the key. The token grants nothing: it is\n" +
			"already expired and names no user. With --alg alone only the reported allow-lists are read.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPreflight(cmd, f)
		},
	}
	flags := cmd.Flags()
	flags.StringArrayVar(&f.consumers, "consumer", nil, "<name>=<preflight URL> of a consumer (repeatable, required)")
	flags.StringVar(&f.dir, "dir", "", "key directory whose next key is tested")
	flags.StringVar(&f.key, "jwt-key", "", "PKCS#8 PEM file of the new key to test")
	flags.StringVar(&f.algorithm, "alg", "", "only read whether each consumer accepts this algorithm")
	cmd.MarkFlagsOneRequired("dir", "jwt-key", "alg")
	cmd.MarkFlagsMutuallyExclusive("dir", "jwt-key", "alg")
	_ = cmd.MarkFlagRequired("consumer")
	registerOutput(cmd, &f.format)

	return cmd
}

// runPreflight checks every consumer, prints the report and fails unless all are
// ready.
func runPreflight(cmd *cobra.Command, f preflightFlags) error {
	output, err := parseOutput(f.format)
	if err != nil {
		return err
	}
	alg, token, err := f.probe()
	if err != nil {
		return err
	}

	results := make([]consumerResult, 0, len(f.consumers))
	ready := true
	for _, spec := range f.consumers {
		name, url, ok := strings.Cut(spec, "=")
		if !ok || name == "" || url == "" {
			return fmt.Errorf("--consumer %q: want <name>=<url>", spec)
		}
		result := consumerResult{Consumer: name, Ready: true}
		if err := askConsumer(cmd.Context(), url, alg, token); err != nil {
			result.Ready, result.Problem, ready = false, err.Error(), false
		}
		results = append(results, result)
	}
	if err := printPreflight(cmd.OutOrStdout(), output, results); err != nil {
		return err
	}
	if !ready {
		return errNotReady
	}

	return nil
}

// probe is the algorithm to check and, when a new key is given, the test token
// signed with it.
func (f preflightFlags) probe() (jwt.Algorithm, string, error) {
	var (
		signer jwt.Signer
		err    error
	)
	switch {
	case f.dir != "":
		signer, err = keyrotation.Dir{Path: f.dir}.Next()
	case f.key != "":
		signer, err = readSigner(f.key)
	default:
		alg, err := jwt.ParseAlgorithm(f.algorithm)
		if err != nil {
			return "", "", fmt.Errorf("--alg: %w", err)
		}

		return alg, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read the new key: %w", err)
	}
	token, err := signer.PreflightToken()
	if err != nil {
		return "", "", fmt.Errorf("sign the test token: %w", err)
	}

	return signer.Algorithm(), token, nil
}

// askConsumer asks one consumer about alg, posting token when there is one.
func askConsumer(ctx context.Context, url string, alg jwt.Algorithm, token string) error {
	method := http.MethodGet
	if token != "" {
		method = http.MethodPost
	}
	body, err := request(ctx, method, url, token)
	if err != nil {
		return err
	}
	var report jwt.PreflightReport
	if err := json.Unmarshal(body, &report); err != nil {
		return fmt.Errorf("not a preflight answer: %w", err)
	}
	if err := report.Missing(alg, token != ""); err != nil {
		return fmt.Errorf("not ready: %w", err)
	}

	return nil
}

// printPreflight writes the result per consumer.
func printPreflight(out io.Writer, format outputFormat, results []consumerResult) error {
	if format == outputJSON {
		return printJSON(out, results)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "CONSUMER\tREADY\tPROBLEM")
	for _, r := range results {
		_, _ = fmt.Fprintf(w, "%s\t%t\t%s\n", r.Consumer, r.Ready, r.Problem)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}

	return nil
}
