package cryptoops_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/totp"
	"go.ralva.dev/identity/v3/internal/cryptoops"
	"go.ralva.dev/identity/v3/internal/testhelper"
	"go.ralva.dev/identity/v3/scope"
)

const (
	allSecrets = `SELECT totp_secret FROM users ORDER BY id`
	allTokens  = `SELECT sealed_tokens FROM accounts ORDER BY id`
)

const (
	totpSecret   = "JBSWY3DPEHPK3PXP"
	oauthTokens  = `{"access_token":"a"}`
	sealedValues = 6
)

func keyring(t *testing.T, current int, versions ...int) *totp.SecretBox {
	t.Helper()
	keys := map[int][]byte{}
	for _, v := range versions {
		keys[v] = bytes.Repeat([]byte{byte(v)}, 32)
	}
	box, err := totp.NewKeyringSecretBox(current, keys)
	require.NoError(t, err)

	return box
}

func insertUser(t *testing.T, db *sql.DB, n int, stored string) string {
	t.Helper()
	var id string
	require.NoError(t, db.QueryRowContext(t.Context(), `INSERT INTO users (email, name, password_hash, totp_secret)
		VALUES ($1, 'reseal', 'x', $2) RETURNING id::text`, fmt.Sprintf("u%d@example.test", n), stored).Scan(&id))

	return id
}

func stored(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), query)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []string
	for rows.Next() {
		var v string
		require.NoError(t, rows.Scan(&v))
		out = append(out, v)
	}
	require.NoError(t, rows.Err())

	return out
}

//nolint:paralleltest // it starts a database
func TestReseal(t *testing.T) {
	pool, cleanup, err := testhelper.StartPostgres()
	require.NoError(t, err)
	defer cleanup()
	db := stdlib.OpenDBFromPool(pool)
	defer func() { require.NoError(t, db.Close()) }()
	ctx := t.Context()
	old := auth.NewTOTPSealer(keyring(t, 1, 1))

	// A plain secret, an unbound one, a bound one on the old key, and one already
	// where the run takes them.
	unbound, err := old.Seal(totpSecret)
	require.NoError(t, err)
	insertUser(t, db, 1, totpSecret)
	insertUser(t, db, 2, unbound)
	third := insertUser(t, db, 3, "")
	bound, err := old.SealFor(auth.SecretBinding{
		Purpose: auth.PurposeTOTPSecret, PoolID: scope.DefaultPoolID, UserID: third,
	}, totpSecret)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `UPDATE users SET totp_secret = $1 WHERE id = $2::uuid`, bound, third)
	require.NoError(t, err)
	fourth := insertUser(t, db, 4, "")
	current, err := auth.NewTOTPSealer(keyring(t, 2, 2)).SealFor(auth.SecretBinding{
		Purpose: auth.PurposeTOTPSecret, PoolID: scope.DefaultPoolID, UserID: fourth,
	}, totpSecret)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `UPDATE users SET totp_secret = $1 WHERE id = $2::uuid`, current, fourth)
	require.NoError(t, err)
	tokens, err := old.Seal(oauthTokens)
	require.NoError(t, err)
	for i := range 2 {
		_, err = db.ExecContext(ctx, `INSERT INTO accounts (user_id, provider, subject, sealed_tokens)
			VALUES ($1::uuid, 'p', $2, $3)`, third, strconv.Itoa(i), tokens)
		require.NoError(t, err)
	}
	before := append(stored(t, db, allSecrets), stored(t, db, allTokens)...)
	unchanged := func(why string) {
		require.Equal(t, before, append(stored(t, db, allSecrets), stored(t, db, allTokens)...), why)
	}

	// A key version the keyring lacks stops the run before any write, even though
	// the rows before it could be moved.
	_, err = cryptoops.Reseal(ctx, db, cryptoops.ResealOptions{Box: keyring(t, 3, 1, 3), Batch: 1})
	require.ErrorIs(t, err, cryptoops.ErrUnreadable)
	require.ErrorIs(t, err, auth.ErrUnknownKeyVersion)
	require.NotContains(t, err.Error(), totpSecret)
	unchanged("missing key version")
	// So does a wrong key under the right number, found only on a current value.
	wrong, err := totp.NewKeyringSecretBox(2, map[int][]byte{
		1: bytes.Repeat([]byte{1}, 32), 2: bytes.Repeat([]byte{9}, 32),
	})
	require.NoError(t, err)
	_, err = cryptoops.Reseal(ctx, db, cryptoops.ResealOptions{Box: wrong})
	require.ErrorIs(t, err, cryptoops.ErrUnreadable)
	unchanged("wrong key")

	next := keyring(t, 2, 1, 2)
	results, err := cryptoops.Reseal(ctx, db, cryptoops.ResealOptions{Box: next, Batch: 2, DryRun: true})
	require.NoError(t, err)
	require.Equal(t, []cryptoops.ResealResult{
		{Kind: cryptoops.KindTOTPSecret, Examined: 4, Stale: 3},
		{Kind: cryptoops.KindOAuthTokens, Examined: 2, Stale: 2},
	}, results)
	unchanged("dry run")

	// An interrupted run leaves some values moved; the next one finishes.
	interrupted, cancel := context.WithCancel(ctx)
	cancel()
	_, err = cryptoops.Reseal(interrupted, db, cryptoops.ResealOptions{Box: next})
	require.ErrorIs(t, err, context.Canceled)
	sealedAlready, changed, err := auth.NewTOTPSealer(next).ResealFor(
		auth.SecretBinding{Purpose: auth.PurposeTOTPSecret, PoolID: scope.DefaultPoolID, UserID: third}, bound)
	require.NoError(t, err)
	require.True(t, changed)
	_, err = db.ExecContext(ctx, `UPDATE users SET totp_secret = $1 WHERE id = $2::uuid`, sealedAlready, third)
	require.NoError(t, err)

	results, err = cryptoops.Reseal(ctx, db, cryptoops.ResealOptions{Box: next, Batch: 1})
	require.NoError(t, err)
	require.Equal(t, 2, results[0].Resealed)
	require.Equal(t, 2, results[1].Resealed)

	counts, err := cryptoops.Status(ctx, db)
	require.NoError(t, err)
	total := int64(0)
	for _, c := range counts {
		if c.Kind == cryptoops.KindTOTPSecret || c.Kind == cryptoops.KindOAuthTokens {
			require.Equal(t, cryptoops.SchemeGCMBound, c.Scheme, c.Kind)
			require.Equal(t, 2, c.KeyVersion, c.Kind)
			total += c.Values
		}
	}
	require.EqualValues(t, sealedValues, total)

	// Each value opens for its owner with the new key alone.
	onlyNew := auth.NewTOTPSealer(keyring(t, 2, 2))
	rows := stored(t, db, `SELECT id::text || ' ' || totp_secret FROM users ORDER BY id`)
	for _, row := range rows {
		id, value := row[:36], row[37:]
		plain, err := onlyNew.OpenFor(
			auth.SecretBinding{Purpose: auth.PurposeTOTPSecret, PoolID: scope.DefaultPoolID, UserID: id}, value)
		require.NoError(t, err)
		require.Equal(t, totpSecret, plain)
	}
	for _, value := range stored(t, db, allTokens) {
		plain, err := onlyNew.OpenFor(
			auth.SecretBinding{Purpose: auth.PurposeOAuthTokens, PoolID: scope.DefaultPoolID, UserID: third}, value)
		require.NoError(t, err)
		require.Equal(t, oauthTokens, plain)
	}
}
