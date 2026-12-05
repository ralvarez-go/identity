package cli_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/internal/testhelper"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/tokenhash"
)

const insertCryptoUser = `INSERT INTO users (email, name, password_hash, totp_secret)
VALUES ($1, 'crypto', $2, $3) RETURNING id::text`

type statusJSON struct {
	Stored []struct {
		Kind       string `json:"kind"`
		Pool       string `json:"pool_id"`
		Scheme     string `json:"scheme"`
		KeyVersion int    `json:"key_version"`
		Count      int    `json:"count"`
	} `json:"stored"`
	SigningKeys []struct {
		KID       string `json:"kid"`
		Algorithm string `json:"algorithm"`
		Role      string `json:"role"`
	} `json:"signing_keys"`
}

// insertUser stores a user of the default pool as a deployment would have left
// it and returns the id.
func insertUser(t *testing.T, db *pgxpool.Pool, email, passwordHash, totpSecret string) string {
	t.Helper()
	var id string
	require.NoError(t, db.QueryRow(t.Context(), insertCryptoUser, email, passwordHash, totpSecret).Scan(&id))

	return id
}

func writeSigningKey(t *testing.T, alg jwt.Algorithm) (file string, signer jwt.Signer) {
	t.Helper()
	signer, err := jwt.GenerateSigner(alg)
	require.NoError(t, err)
	data, err := signer.MarshalPEM()
	require.NoError(t, err)
	file = filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(file, data, 0o600))

	return file, signer
}

func TestCryptoStatus_signingKeysNeedNoDatabase(t *testing.T) {
	t.Parallel()
	file, signer := writeSigningKey(t, jwt.AlgorithmMLDSA65)
	body, err := jwt.NewVerificationJWKS(signer.VerificationKey()).JSON()
	require.NoError(t, err)
	set := filepath.Join(t.TempDir(), "jwks.json")
	require.NoError(t, os.WriteFile(set, body, 0o600))

	out, err := run(t, "crypto", "status", "--jwt-key", file, "--jwks", set, "-o", "json")
	require.NoError(t, err)
	var report statusJSON
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	require.Len(t, report.SigningKeys, 2)
	require.Equal(t, signer.KID(), report.SigningKeys[0].KID)
	require.Equal(t, "ML-DSA-65", report.SigningKeys[0].Algorithm)
	require.NotContains(t, out, "PRIVATE")

	_, err = run(t, "crypto", "status")
	require.Error(t, err)
	_, err = run(t, "crypto", "status", "--jwt-key", file, "-o", "xml")
	require.Error(t, err)
}

//nolint:paralleltest // it starts a database
func TestCryptoStatus_countsEverySchemeAndKeyVersion(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	require.NoError(t, err)
	defer cleanup()
	ctx := t.Context()
	dsn := pool.Config().ConnString()

	const secret = "JBSWY3DPEHPK3PXP"
	insertUser(t, pool, "plain@example.test", "$argon2id$v=19$x", secret)
	insertUser(t, pool, "unbound@example.test", "$2a$10$x", "enc:v1:c2VhbGVk")
	insertUser(t, pool, "bound@example.test", "$2a$10$y", "enc:v2:gcm-aad:c2VhbGVk")
	id := insertUser(t, pool, "later@example.test", "scrypt$x", "enc:v3:other:c2VhbGVk")
	_, err = pool.Exec(ctx, `INSERT INTO accounts (user_id, provider, subject, sealed_tokens)
		VALUES ($1, 'p', 's', 'enc:v1:c2VhbGVk')`, id)
	require.NoError(t, err)
	for _, hash := range []string{tokenhash.Sum("a"), "h2:" + tokenhash.Sum("b"), "h3:v7:" + tokenhash.Sum("c")} {
		_, err = pool.Exec(ctx, `INSERT INTO backup_codes (id, user_id, hash, pool_id)
			VALUES (gen_random_uuid(), $1, $2, $3)`, id, hash, scope.DefaultPoolID)
		require.NoError(t, err)
	}

	_, err = pool.Exec(ctx, `INSERT INTO access_tokens (id, user_id, hash, expires_at, pool_id, app_id)
		VALUES (gen_random_uuid(), $1, $2, now() + interval '1 hour', $3, $4)`,
		id, tokenhash.Sum("d"), scope.DefaultPoolID, scope.DefaultApplicationID)
	require.NoError(t, err)

	out, err := run(t, "crypto", "status", "--dsn", dsn, "-o", "json")
	require.NoError(t, err)
	require.NotContains(t, out, secret)
	require.NotContains(t, out, "c2VhbGVk")
	var report statusJSON
	require.NoError(t, json.Unmarshal([]byte(out), &report))

	type row struct {
		kind, scheme   string
		version, count int
	}
	got := make([]row, 0, len(report.Stored))
	for _, c := range report.Stored {
		require.Equal(t, scope.DefaultPoolID, c.Pool)
		got = append(got, row{kind: c.Kind, scheme: c.Scheme, version: c.KeyVersion, count: c.Count})
	}
	require.ElementsMatch(t, []row{
		{"password-hash", "argon2id", 0, 1},
		{"password-hash", "bcrypt", 0, 2},
		{"password-hash", "unknown", 0, 1},
		{"totp-secret", "plain", 0, 1},
		{"totp-secret", "gcm", 1, 1},
		{"totp-secret", "gcm-aad", 2, 1},
		{"totp-secret", "unknown", 3, 1},
		{"oauth-tokens", "gcm", 1, 1},
		{"backup-code", "sha256", 0, 1},
		{"backup-code", "hmac-sha256", 0, 1},
		{"backup-code", "hmac-sha256-keyring", 7, 1},
		{"access-token-digest", "sha256", 0, 1},
	}, got)

	table, err := run(t, "crypto", "status", "--dsn", dsn)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(table, "KIND"), table)
}

func TestCryptoReseal_requiresKeysFromFiles(t *testing.T) {
	t.Parallel()
	_, err := run(t, "crypto", "reseal", "--dsn", "postgres://invalid")
	require.ErrorContains(t, err, "--secretbox-key-file")
	_, err = run(t, "crypto", "reseal", "--secretbox-key-file", "bm90LWEtZmlsZQ==")
	require.ErrorContains(t, err, "<version>=<file>")
}

//nolint:paralleltest // it starts a database
func TestCryptoReseal_movesAPlainSecret(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	require.NoError(t, err)
	defer cleanup()
	dsn := pool.Config().ConnString()
	insertUser(t, pool, "reseal@example.test", "x", "JBSWY3DPEHPK3PXP")
	key := filepath.Join(t.TempDir(), "secretbox")
	require.NoError(t, os.WriteFile(key, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600))
	args := []string{"crypto", "reseal", "--dsn", dsn, "--secretbox-key-file", "1=" + key}

	out, err := run(t, append(args, "--dry-run")...)
	require.NoError(t, err)
	require.Regexp(t, `totp-secret\s+1\s+1\s+0\s+0`, out)
	out, err = run(t, args...)
	require.NoError(t, err)
	require.Regexp(t, `totp-secret\s+1\s+1\s+1\s+0`, out)
	out, err = run(t, args...)
	require.NoError(t, err)
	require.Regexp(t, `totp-secret\s+1\s+0\s+0\s+0`, out)
}
