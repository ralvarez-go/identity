package cli

import (
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/internal/keyrotation"
)

// defaultMinPublished is how long a key stays published before it may sign: the
// default cache lifetime of jwt.JWKSClient.
const defaultMinPublished = 10 * time.Minute

// rotationReport is what every rotate step prints. It holds no key material.
type rotationReport struct {
	Stage keyrotation.Stage `json:"stage"`
	Keys  []signingKey      `json:"keys"`
}

// rotateFlags are the flags the rotate steps share.
type rotateFlags struct {
	dir    string
	format string
}

func newKeysRotate() *cobra.Command {
	f := &rotateFlags{}
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate the signing key of a key directory, one reversible stage at a time",
		Long: "Rotate the signing key, or change its algorithm, in stages:\n\n" +
			"  init      create the key directory around the current key\n" +
			"  publish   add the next key to the JWKS; the current one keeps signing\n" +
			"  activate  sign with the next key; the former one stays published\n" +
			"  retire    unpublish the former key, once its tokens have expired\n" +
			"  rollback  undo the last stage\n\n" +
			"Restart the issuer after each stage; it reads the directory with jwt.LoadKeyDir. Private keys are\n" +
			"written with mode 600, never printed, and never deleted.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	cmd.PersistentFlags().StringVar(&f.dir, "dir", "", "the key directory (required)")
	cmd.PersistentFlags().StringVarP(&f.format, "output", "o", string(outputTable), "output format: table or json")
	cmd.AddCommand(
		newRotateInit(f), newRotatePublish(f), newRotateActivate(f),
		newRotateStep(f, "retire", "Unpublish the former key", keyrotation.Dir.Retire),
		newRotateStep(f, "rollback", "Undo the last stage", keyrotation.Dir.Rollback),
		newRotateStep(f, "show", "Show the stage and the keys", keyrotation.Dir.Load),
	)

	return cmd
}

func newRotateInit(f *rotateFlags) *cobra.Command {
	var from, algorithm string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create the key directory around the current signing key, or a new one",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return f.run(cmd, func(d keyrotation.Dir) (keyrotation.State, error) {
				signer, err := signerFrom(from, algorithm)
				if err != nil {
					return keyrotation.State{}, err
				}

				return d.Init(signer)
			})
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "PKCS#8 PEM file of the key signing today")
	cmd.Flags().StringVar(&algorithm, "alg", "", "generate a first key of this algorithm instead: "+algorithmNames())
	cmd.MarkFlagsOneRequired("from", "alg")
	cmd.MarkFlagsMutuallyExclusive("from", "alg")

	return cmd
}

func newRotatePublish(f *rotateFlags) *cobra.Command {
	var (
		algorithm string
		ttl       time.Duration
	)
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Generate the next key and publish it without signing with it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return f.run(cmd, func(d keyrotation.Dir) (keyrotation.State, error) {
				next, err := signerFrom("", algorithm)
				if err != nil {
					return keyrotation.State{}, err
				}

				return d.Publish(next, ttl)
			})
		},
	}
	cmd.Flags().StringVar(&algorithm, "alg", "", "algorithm of the next key (required): "+algorithmNames())
	cmd.Flags().DurationVar(&ttl, "token-ttl", 0,
		"longest lifetime of a signed token, plus clock skew and restart time (required)")
	_ = cmd.MarkFlagRequired("alg")
	_ = cmd.MarkFlagRequired("token-ttl")

	return cmd
}

func newRotateActivate(f *rotateFlags) *cobra.Command {
	var minPublished time.Duration
	cmd := &cobra.Command{
		Use:   "activate",
		Short: "Sign with the published key",
		Long: "Sign with the published key. Run it only once every verifier accepts the key's algorithm\n" +
			"(\"identity crypto preflight\") and has had time to read the new JWKS.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return f.run(cmd, func(d keyrotation.Dir) (keyrotation.State, error) {
				return d.Activate(minPublished)
			})
		},
	}
	cmd.Flags().DurationVar(&minPublished, "min-published", defaultMinPublished,
		"how long the key must have been published")

	return cmd
}

// newRotateStep builds a step that takes no flags of its own.
func newRotateStep(
	f *rotateFlags, use, short string, step func(keyrotation.Dir) (keyrotation.State, error),
) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return f.run(cmd, step)
		},
	}
}

// run applies step to the directory and prints where the rotation stands.
func (f *rotateFlags) run(cmd *cobra.Command, step func(keyrotation.Dir) (keyrotation.State, error)) error {
	output, err := parseOutput(f.format)
	if err != nil {
		return err
	}
	if f.dir == "" {
		return errors.New("--dir is required")
	}
	dir := keyrotation.Dir{Path: f.dir}
	state, err := step(dir)
	if err != nil {
		return fmt.Errorf("rotate: %w", err)
	}

	return printRotation(cmd.OutOrStdout(), output, dir.Path, state)
}

// signerFrom reads the key file, or generates a key of the algorithm.
func signerFrom(file, algorithm string) (jwt.Signer, error) {
	if file != "" {
		return readSigner(file)
	}
	alg, err := jwt.ParseAlgorithm(algorithm)
	if err != nil {
		return jwt.Signer{}, fmt.Errorf("--alg: %w", err)
	}
	signer, err := jwt.GenerateSigner(alg)
	if err != nil {
		return jwt.Signer{}, fmt.Errorf("generate a key: %w", err)
	}

	return signer, nil
}

// printRotation writes the stage and the public description of the keys.
func printRotation(out io.Writer, format outputFormat, dir string, state keyrotation.State) error {
	keys, err := jwt.LoadKeyDir(dir)
	if err != nil {
		return fmt.Errorf("read the keys: %w", err)
	}
	report := rotationReport{
		Stage: state.Stage,
		Keys:  []signingKey{{KID: keys.Signer.KID(), Algorithm: keys.Signer.Algorithm(), Role: roleSigning}},
	}
	for _, key := range keys.Published {
		report.Keys = append(report.Keys, signingKey{KID: key.KID, Algorithm: key.Algorithm, Role: rolePublished})
	}
	if format == outputJSON {
		return printJSON(out, report)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "stage: %s\n", report.Stage)
	_, _ = fmt.Fprintln(w, "SIGNING KEY\tALGORITHM\tROLE")
	for _, key := range report.Keys {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", key.KID, key.Algorithm, key.Role)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}

	return nil
}
