package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
	"go.ralva.dev/identity/v3/internal/keyrotation"
)

// consumer serves the preflight of a verifier that holds keys and accepts the
// listed algorithms, and keeps the tokens posted to it.
func consumer(
	t *testing.T, accept []jwt.Algorithm, keys ...jwt.VerificationKey,
) (url string, verifier *jwt.Verifier, posted *[]string) {
	t.Helper()
	verifier, err := jwt.NewVerifier(jwt.VerifierConfig{
		Keys: jwt.NewStaticVerificationKeys(keys...), Accept: accept,
		Issuer: "https://id.example.test", Audience: []string{"app"}, Leeway: time.Hour,
	})
	require.NoError(t, err)
	posted = &[]string{}
	handler := jwt.PreflightHandler(verifier)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			*posted = append(*posted, string(body))
			r.Body = io.NopCloser(strings.NewReader(string(body)))
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	return server.URL, verifier, posted
}

func TestCryptoPreflight(t *testing.T) {
	t.Parallel()
	current, err := jwt.GenerateSigner(jwt.AlgorithmEdDSA)
	require.NoError(t, err)
	next, err := jwt.GenerateSigner(jwt.AlgorithmMLDSA65)
	require.NoError(t, err)
	dir := keyrotation.Dir{Path: filepath.Join(t.TempDir(), "keys")}
	_, err = dir.Init(current)
	require.NoError(t, err)
	_, err = dir.Publish(next, time.Hour)
	require.NoError(t, err)

	both := []jwt.Algorithm{jwt.AlgorithmEdDSA, jwt.AlgorithmMLDSA65}
	ready, verifier, posted := consumer(t, both, current.VerificationKey(), next.VerificationKey())
	oldOnly, _, _ := consumer(t, nil, current.VerificationKey(), next.VerificationKey())
	staleKeys, _, _ := consumer(t, both, current.VerificationKey())

	out, err := run(t, "crypto", "preflight", "--dir", dir.Path, "--consumer", "ready="+ready)
	require.NoError(t, err, out)
	require.Regexp(t, `ready\s+true`, out)

	// The test token grants nothing, even to a consumer that takes the algorithm.
	require.Len(t, *posted, 1)
	claims, err := verifier.ValidateAccessFor(t.Context(), (*posted)[0], "app")
	require.Error(t, err)
	require.Equal(t, auth.Claims{}, claims)

	// A consumer that only accepts Ed25519 fails it, whichever way it is asked.
	for _, how := range [][]string{{"--dir", dir.Path}, {"--alg", "ML-DSA-65"}} {
		args := append([]string{
			"crypto", "preflight", "--consumer", "ready=" + ready, "--consumer", "old=" + oldOnly,
		}, how...)
		out, err = run(t, args...)
		require.ErrorContains(t, err, "preflight failed")
		require.Regexp(t, `old\s+false`, out)
		require.Regexp(t, `ready\s+true`, out)
	}

	// A consumer that allows the algorithm but has not read the key, and one that
	// cannot be asked, fail too.
	for _, url := range []string{staleKeys, "http://127.0.0.1:1"} {
		_, err = run(t, "crypto", "preflight", "--dir", dir.Path, "--consumer", "x="+url)
		require.ErrorContains(t, err, "preflight failed")
	}

	// A real token is no preflight token, even an expired one.
	issuer, err := jwt.NewKeyedIssuer(jwt.KeyedConfig{Signer: next, AccessTTL: -time.Hour})
	require.NoError(t, err)
	token, err := issuer.IssueAccess(t.Context(), "someone", auth.Claims{})
	require.NoError(t, err)
	require.False(t, verifier.CheckPreflight(t.Context(), token.Raw))
	require.False(t, issuer.CheckPreflight(t.Context(), token.Raw))
}
