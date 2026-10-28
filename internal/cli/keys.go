package cli

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ralvarezdev/identity/v2/auth/jwt"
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
	cmd.AddCommand(&cobra.Command{
		Use:   "generate jwt|secretbox|pepper",
		Short: "Print a key to stdout (never to a file)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch kind := keyKind(args[0]); kind {
			case keyJWT:
				return generateJWT(cmd)
			case keySecretBox, keyPepper:
				return generateSecret(cmd, kind)
			default:
				return fmt.Errorf("unknown key kind %q (want jwt, secretbox or pepper)", args[0])
			}
		},
	})

	return cmd
}

// generateJWT prints an Ed25519 key pair: the key id, the PKCS#8 PEM that
// jwt.ParsePrivateKeyPEM reads, and the public key in base64 for a verifier.
func generateJWT(cmd *cobra.Command) error {
	key, err := jwt.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate jwt key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key.Private)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "KID=%s\n", key.KID)
	fmt.Fprintf(out, "PUBLIC_KEY_BASE64=%s\n", base64.StdEncoding.EncodeToString(key.Public().Key))
	fmt.Fprintf(out, "PRIVATE_KEY_PEM<<EOF\n%sEOF\n", pemBytes)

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
