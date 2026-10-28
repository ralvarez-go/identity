package cli_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/cli"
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
