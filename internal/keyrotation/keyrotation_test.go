package keyrotation_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/internal/keyrotation"
)

const (
	ttl          = time.Hour
	minPublished = 10 * time.Minute
)

// deployment is an issuer and a verifier restarted from the key directory, plus
// every token issued so far.
type deployment struct {
	dir    keyrotation.Dir
	clock  time.Time
	tokens []auth.AccessToken
}

// restart loads the directory as a restarted process does, issues a token and
// requires every token still inside its lifetime to verify, on the new issuer
// and on a verifier fed by its JWKS.
func (d *deployment) restart(t *testing.T, stage string, wantSigner jwt.Algorithm) {
	t.Helper()
	ctx := context.Background()
	keys, err := jwt.LoadKeyDir(d.dir.Path)
	require.NoError(t, err, stage)
	require.Equal(t, wantSigner, keys.Signer.Algorithm(), stage)
	issuer, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{Signer: keys.Signer, Published: keys.Published, AccessTTL: ttl})
	require.NoError(t, err, stage)
	body, err := issuer.JWKS().JSON()
	require.NoError(t, err, stage)
	published, err := jwt.ParseVerificationKeys(body)
	require.NoError(t, err, stage)
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys: jwt.NewStaticVerificationKeys(published...), Accept: jwt.Algorithms(),
	})
	require.NoError(t, err, stage)

	token, err := issuer.IssueAccess(ctx, "subject", auth.Claims{})
	require.NoError(t, err, stage)
	// The token's lifetime counted on the rotation's clock.
	token.ExpiresAt = d.clock.Add(ttl)
	d.tokens = append(d.tokens, token)
	for i, issued := range d.tokens {
		if !d.clock.Before(issued.ExpiresAt) {
			continue
		}
		_, err := verifier.ValidateAccess(ctx, issued.Raw)
		require.NoError(t, err, "%s: live token %d rejected", stage, i)
	}
}

func newDeployment(t *testing.T) *deployment {
	t.Helper()
	d := &deployment{clock: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)}
	d.dir = keyrotation.Dir{Path: filepath.Join(t.TempDir(), "keys"), Now: func() time.Time { return d.clock }}
	first, err := jwt.GenerateSigner(jwt.AlgorithmEdDSA)
	require.NoError(t, err)
	_, err = d.dir.Init(first)
	require.NoError(t, err)
	_, err = d.dir.Init(first)
	require.ErrorIs(t, err, keyrotation.ErrExists)

	return d
}

// A whole change of algorithm, rolling back at every stage on the way, with no
// token rejected before it expires.
func TestRotationEndToEnd(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	next, err := jwt.GenerateSigner(jwt.AlgorithmMLDSA65)
	require.NoError(t, err)
	publish := func() {
		_, err := d.dir.Publish(next, ttl)
		require.NoError(t, err)
	}
	activate := func() {
		_, err := d.dir.Activate(minPublished)
		require.ErrorIs(t, err, keyrotation.ErrTooEarly)
		d.clock = d.clock.Add(minPublished)
		_, err = d.dir.Activate(minPublished)
		require.NoError(t, err)
	}
	rollback := func() {
		_, err := d.dir.Rollback()
		require.NoError(t, err)
	}
	d.restart(t, "initial", jwt.AlgorithmEdDSA)

	publish()
	d.restart(t, "published", jwt.AlgorithmEdDSA)
	rollback()
	d.restart(t, "publication undone", jwt.AlgorithmEdDSA)

	publish()
	activate()
	d.restart(t, "activated", jwt.AlgorithmMLDSA65)
	rollback()
	d.restart(t, "activation undone", jwt.AlgorithmEdDSA)
	_, err = d.dir.Rollback()
	require.ErrorIs(t, err, keyrotation.ErrTooEarly, "the new key signed: it stays published")

	activate()
	d.restart(t, "activated again", jwt.AlgorithmMLDSA65)
	_, err = d.dir.Retire()
	require.ErrorIs(t, err, keyrotation.ErrTooEarly)
	d.clock = d.clock.Add(ttl)
	_, err = d.dir.Retire()
	require.NoError(t, err)
	d.restart(t, "retired", jwt.AlgorithmMLDSA65)

	rollback()
	d.restart(t, "retirement undone", jwt.AlgorithmMLDSA65)
	keys, err := jwt.LoadKeyDir(d.dir.Path)
	require.NoError(t, err)
	require.Len(t, keys.Published, 1)
	_, err = d.dir.Retire()
	require.NoError(t, err)
	_, err = d.dir.Activate(0)
	require.ErrorIs(t, err, keyrotation.ErrStage)
}

func TestKeyDirectoryModesAndManifest(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	next, err := jwt.GenerateSigner(jwt.AlgorithmEdDSA)
	require.NoError(t, err)
	state, err := d.dir.Publish(next, ttl)
	require.NoError(t, err)

	info, err := os.Stat(d.dir.Path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	for _, name := range []string{state.Signer, state.Other} {
		info, err := os.Stat(filepath.Join(d.dir.Path, name))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), name)
	}
	manifest := filepath.Join(d.dir.Path, jwt.KeyDirManifest)
	data, err := os.ReadFile(manifest)
	require.NoError(t, err)
	require.NotContains(t, string(data), "PRIVATE")

	// The manifest cannot point outside the directory.
	require.NoError(t, os.WriteFile(manifest, []byte(`{"signer":"../x.key"}`), 0o600))
	_, err = jwt.LoadKeyDir(d.dir.Path)
	require.ErrorIs(t, err, jwt.ErrInvalidKey)
}

func TestFailedCheckLeavesPreviousManifestIntact(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	next, err := jwt.GenerateSigner(jwt.AlgorithmEdDSA)
	require.NoError(t, err)
	state, err := d.dir.Publish(next, ttl)
	require.NoError(t, err)

	manifestPath := filepath.Join(d.dir.Path, jwt.KeyDirManifest)
	before, err := os.ReadFile(manifestPath)
	require.NoError(t, err)

	// Corrupt the published key file so checking the candidate manifest fails.
	require.NoError(t, os.WriteFile(filepath.Join(d.dir.Path, state.Other), []byte("not-a-key"), 0o600))
	d.clock = d.clock.Add(minPublished)
	_, err = d.dir.Activate(minPublished)
	require.Error(t, err)

	after, err := os.ReadFile(manifestPath)
	require.NoError(t, err)
	require.Equal(t, string(before), string(after), "previous manifest must stay unchanged on failed check")
}
