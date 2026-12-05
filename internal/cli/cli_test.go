package cli_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/internal/cli"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := cli.NewRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())

	return out.String(), err
}

func TestKeysGenerateJWT(t *testing.T) {
	t.Parallel()
	out, err := run(t, "keys", "generate", "jwt")
	if err != nil {
		t.Fatalf("keys generate jwt: %v", err)
	}
	for _, want := range []string{"KID=", "PUBLIC_KEY_BASE64=", "PRIVATE_KEY_PEM<<EOF"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	line := out[strings.Index(out, "PUBLIC_KEY_BASE64=")+len("PUBLIC_KEY_BASE64="):]
	line = strings.SplitN(line, "\n", 2)[0]
	key, err := base64.StdEncoding.DecodeString(line)
	if err != nil || len(key) != 32 {
		t.Errorf("public key = %d bytes, %v; want 32", len(key), err)
	}
}

func TestKeysGenerateSecret(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"secretbox", "pepper"} {
		out, err := run(t, "keys", "generate", kind)
		if err != nil {
			t.Fatalf("keys generate %s: %v", kind, err)
		}
		prefix := strings.ToUpper(kind) + "_BASE64="
		if !strings.HasPrefix(out, prefix) {
			t.Fatalf("%s output = %q", kind, out)
		}
		value := strings.TrimSpace(strings.TrimPrefix(out, prefix))
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(raw) != 32 {
			t.Errorf("%s = %d bytes, %v; want 32", kind, len(raw), err)
		}
	}
}

func TestKeysGenerateUnknown(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "keys", "generate", "nope"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestMigrateRequiresDSN(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "migrate", "up"); err == nil || !strings.Contains(err.Error(), "DSN") {
		t.Fatalf("err = %v, want the DSN error", err)
	}
}

func TestMigrateDownRefusesSlices(t *testing.T) {
	t.Parallel()
	_, err := run(t, "migrate", "down", "--slice", "tenancy=/tmp")
	if err == nil || !strings.Contains(err.Error(), "forward-only") {
		t.Fatalf("err = %v, want the forward-only error", err)
	}
}

func TestValidateNothingToCheck(t *testing.T) {
	t.Parallel()
	_, err := run(t, "validate", "--keys-only")
	if err == nil || !strings.Contains(err.Error(), "nothing to validate") {
		t.Fatalf("err = %v, want the nothing-to-validate error", err)
	}
}

func TestValidateKeys(t *testing.T) {
	t.Parallel()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	out, err := run(t, "validate", "--keys-only",
		"--secretbox-key", key, "--pepper", key, "--ceremony-key", key)
	if err != nil {
		t.Fatalf("validate: %v\n%s", err, out)
	}
	for _, want := range []string{"secretbox-key", "pepper", "ceremony-key", "configuration valid"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "failed") {
		t.Errorf("a valid configuration reported a failure:\n%s", out)
	}
}

func TestValidateRejectsShortPepper(t *testing.T) {
	t.Parallel()
	out, err := run(t, "validate", "--keys-only",
		"--pepper", base64.StdEncoding.EncodeToString(make([]byte, 8)))
	if err == nil || !strings.Contains(err.Error(), "pepper") {
		t.Fatalf("err = %v, want the pepper failure", err)
	}
	if !strings.Contains(out, "failed") {
		t.Errorf("output does not report the failure:\n%s", out)
	}
}

func TestValidateRejectsBadBase64(t *testing.T) {
	t.Parallel()
	_, err := run(t, "validate", "--keys-only", "--ceremony-key", "not base64!")
	if err == nil || !strings.Contains(err.Error(), "ceremony-key") {
		t.Fatalf("err = %v, want the ceremony-key failure", err)
	}
}

func TestValidateJWTKey(t *testing.T) {
	t.Parallel()
	key, err := jwt.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key.Private)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "jwt.pem")
	if err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "validate", "--keys-only", "--jwt-key", file)
	if err != nil {
		t.Fatalf("validate: %v\n%s", err, out)
	}
	if !strings.Contains(out, "kid="+key.KID) {
		t.Errorf("output does not report the key id:\n%s", out)
	}
}

func TestValidateRequiresDSN(t *testing.T) {
	t.Setenv("IDENTITY_DSN", "")
	if _, err := run(t, "validate"); err == nil || !strings.Contains(err.Error(), "DSN") {
		t.Fatalf("err = %v, want the DSN error", err)
	}
}

// The algorithm of a signing key is chosen at generation and read back from the
// key file.
func TestKeysGenerateJWT_chosenAlgorithm(t *testing.T) {
	t.Parallel()
	for _, alg := range jwt.Algorithms() {
		out, err := run(t, "keys", "generate", "jwt", "--alg", alg.String())
		require.NoError(t, err)
		_, rest, ok := strings.Cut(out, "PRIVATE_KEY_PEM<<EOF\n")
		require.True(t, ok)
		private, _, ok := strings.Cut(rest, "EOF\n")
		require.True(t, ok)

		file := filepath.Join(t.TempDir(), "jwt.pem")
		require.NoError(t, os.WriteFile(file, []byte(private), 0o600))
		report, err := run(t, "validate", "--keys-only", "--jwt-key", file)
		require.NoError(t, err)
		require.Contains(t, report, "alg="+alg.String())
	}

	_, err := run(t, "keys", "generate", "jwt", "--alg", "RS256")
	require.ErrorIs(t, err, jwt.ErrUnknownAlgorithm)
}

// A rotation to another algorithm through the command, with no private key on
// the output.
func TestKeysRotate(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "keys")
	step := func(args ...string) string {
		out, err := run(t, append([]string{"keys", "rotate", "--dir", dir}, args...)...)
		require.NoError(t, err, out)
		require.NotContains(t, out, "PRIVATE")

		return out
	}
	step("init", "--alg", "EdDSA")
	require.Contains(t, step("publish", "--alg", "ML-DSA-65", "--token-ttl", "1h"), "stage: published")
	_, err := run(t, "keys", "rotate", "--dir", dir, "activate")
	require.ErrorContains(t, err, "too early")
	require.Contains(t, step("activate", "--min-published", "0s"), "stage: activated")
	_, err = run(t, "keys", "rotate", "--dir", dir, "retire")
	require.ErrorContains(t, err, "too early")
	require.Contains(t, step("rollback"), "stage: published")
	require.Contains(t, step("show", "-o", "json"), `"algorithm": "ML-DSA-65"`)

	keys, err := jwt.LoadKeyDir(dir)
	require.NoError(t, err)
	require.Equal(t, jwt.AlgorithmEdDSA, keys.Signer.Algorithm())

	_, err = run(t, "keys", "rotate", "--dir", dir, "init")
	require.Error(t, err)
}
