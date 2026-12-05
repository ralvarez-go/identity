package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"go.ralva.dev/identity/v3/auth/jwt"
)

const secretKeyBytes = 32

const (
	keyJWT       keyKind = "jwt"
	keySecretBox keyKind = "secretbox"
	keyPepper    keyKind = "pepper"
)

// keyKind is the kind of key `keys generate` prints.
type keyKind string

func newKeysCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "keys", Short: "Generate deployment keys"}
	var algorithm string
	generate := &cobra.Command{
		Use:   "generate jwt|secretbox|pepper",
		Short: "Print a key to stdout (never to a file)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch kind := keyKind(args[0]); kind {
			case keyJWT:
				return generateJWT(cmd, algorithm)
			case keySecretBox, keyPepper:
				return generateSecret(cmd, kind)
			default:
				return fmt.Errorf("unknown key kind %q (want jwt, secretbox or pepper)", args[0])
			}
		},
	}
	generate.Flags().StringVar(&algorithm, "alg", jwt.AlgEdDSA,
		"signing algorithm of a jwt key: "+algorithmNames())
	cmd.AddCommand(generate, newKeysRotate())

	return cmd
}

// algorithmNames lists the vetted signing algorithms for a flag's help.
func algorithmNames() string {
	algs := jwt.Algorithms()
	names := make([]string, len(algs))
	for i, alg := range algs {
		names[i] = alg.String()
	}

	return strings.Join(names, ", ")
}

// generateJWT prints a signing key pair of the named algorithm: the key id, the
// PKCS#8 PEM that jwt.ParseSignerPEM reads, and the public key for a verifier:
// in base64 for Ed25519, as before, and as PKIX PEM otherwise.
func generateJWT(cmd *cobra.Command, name string) error {
	alg, err := jwt.ParseAlgorithm(name)
	if err != nil {
		return fmt.Errorf("--alg: %w", err)
	}
	signer, err := jwt.GenerateSigner(alg)
	if err != nil {
		return fmt.Errorf("generate jwt key: %w", err)
	}
	private, err := signer.MarshalPEM()
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	public := signer.VerificationKey()

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "KID=%s\n", signer.KID())
	if raw, ok := public.Key.(ed25519.PublicKey); ok {
		fmt.Fprintf(out, "PUBLIC_KEY_BASE64=%s\n", base64.StdEncoding.EncodeToString(raw))
	} else {
		publicPEM, err := public.MarshalPEM()
		if err != nil {
			return fmt.Errorf("marshal public key: %w", err)
		}
		fmt.Fprintf(out, "ALG=%s\n", alg)
		fmt.Fprintf(out, "PUBLIC_KEY_PEM<<EOF\n%sEOF\n", publicPEM)
	}
	fmt.Fprintf(out, "PRIVATE_KEY_PEM<<EOF\n%sEOF\n", private)

	return nil
}

// generateSecret prints 32 random bytes in base64, for SecretBox or the
// backup-code pepper.
func generateSecret(cmd *cobra.Command, kind keyKind) error {
	buf := make([]byte, secretKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("read random bytes: %w", err)
	}
	fmt.Fprintf(
		cmd.OutOrStdout(),
		"%s_BASE64=%s\n",
		strings.ToUpper(string(kind)),
		base64.StdEncoding.EncodeToString(buf),
	)

	return nil
}
