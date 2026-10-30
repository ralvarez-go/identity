package serviceaccount_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
)

const (
	poolOne = "00000000-0000-7000-8000-0000000000b1"
	poolTwo = "00000000-0000-7000-8000-0000000000b2"
)

func TestParseClientID(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		id       string
		wantPool string
		wantOK   bool
	}{
		"prefixed":             {poolOne + ".0123456789abcdef01234567", poolOne, true},
		"legacy has no dot":    {"sa_0123456789abcdef01234567", "", false},
		"empty":                {"", "", false},
		"malformed prefix":     {"not-a-uuid.0123456789abcdef", "", false},
		"upper case prefix":    {strings.ToUpper(poolOne) + ".0123456789abcdef", "", false},
		"no random part":       {poolOne + ".", "", false},
		"two dots":             {poolOne + ".ab.cd", "", false},
		"a colon is not a dot": {poolOne + ":0123456789abcdef", "", false},
		"random part not hex":  {poolOne + ".zzzz", "", false},
	} {
		pool, ok := serviceaccount.ParseClientID(tc.id)
		require.Equal(t, tc.wantOK, ok, name)
		require.Equal(t, tc.wantPool, pool, name)
	}
}

func TestIsLegacyClientID(t *testing.T) {
	t.Parallel()
	require.True(t, serviceaccount.IsLegacyClientID("sa_0123456789abcdef"))
	require.False(t, serviceaccount.IsLegacyClientID(poolOne+".0123456789abcdef"))
	require.False(t, serviceaccount.IsLegacyClientID(""), "an empty id is not a legacy id, it is nothing")
	require.False(t, serviceaccount.IsLegacyClientID("x.y"), "a dotted id is malformed, not legacy")
}

func TestCreateBuildsTheClientIDFromThePoolOnTheContext(t *testing.T) {
	t.Parallel()
	svc := serviceaccount.NewService(newMemRepo())
	ctx := scope.WithPool(t.Context(), poolTwo)

	account, _, err := svc.Create(ctx, "app-1", "ci")
	require.NoError(t, err)
	pool, ok := serviceaccount.ParseClientID(account.ClientID)
	require.True(t, ok, "the generated id %q must parse", account.ClientID)
	require.Equal(t, poolTwo, pool)
}

func TestCreateInTheDefaultPoolWhenNoneIsOnTheContext(t *testing.T) {
	t.Parallel()
	svc := serviceaccount.NewService(newMemRepo())
	account, _, err := svc.Create(t.Context(), "app-1", "ci")
	require.NoError(t, err)
	pool, ok := serviceaccount.ParseClientID(account.ClientID)
	require.True(t, ok)
	require.Equal(t, scope.DefaultPoolID, pool)
}

func TestAuthenticateRefusesAnotherPoolsPrefix(t *testing.T) {
	t.Parallel()
	repo := newMemRepo()
	svc := serviceaccount.NewService(repo)
	inOne := scope.WithPool(t.Context(), poolOne)
	account, secret, err := svc.Create(inOne, "app-1", "ci")
	require.NoError(t, err)

	_, err = svc.Authenticate(inOne, account.ClientID, secret)
	require.NoError(t, err)
	// The same id and a correct secret, presented inside another pool: a forged
	// routing hint finds nothing, and says so like any other failure.
	_, err = svc.Authenticate(scope.WithPool(t.Context(), poolTwo), account.ClientID, secret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
}

func TestAuthenticateRefusesAMalformedPrefix(t *testing.T) {
	t.Parallel()
	svc := serviceaccount.NewService(newMemRepo())
	_, err := svc.Authenticate(t.Context(), "not-a-uuid.abcdef", "secret")
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
}

func TestLegacyClientIDs(t *testing.T) {
	t.Parallel()
	repo := newMemRepo()
	legacy := serviceaccount.Record{
		ID: "legacy-1", ClientID: "sa_deadbeefdeadbeef", Name: "old", AppID: "app-1",
	}
	svc := serviceaccount.NewService(repo)
	account, secret, err := svc.Create(t.Context(), "app-1", "seed")
	require.NoError(t, err)
	legacy.SecretHash = repo.byClient[account.ClientID].SecretHash
	repo.byClient[legacy.ClientID] = legacy

	t.Run("allowed by default, so a single-pool instance keeps working", func(t *testing.T) {
		t.Parallel()
		got, err := svc.Authenticate(t.Context(), legacy.ClientID, secret)
		require.NoError(t, err)
		require.Equal(t, "legacy-1", got.ID)
	})
	t.Run("refused when the instance turns them off", func(t *testing.T) {
		t.Parallel()
		strict := serviceaccount.NewService(repo, serviceaccount.WithLegacyClientIDs(false))
		_, err := strict.Authenticate(t.Context(), legacy.ClientID, secret)
		require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
		// A prefixed id is unaffected.
		_, err = strict.Authenticate(t.Context(), account.ClientID, secret)
		require.NoError(t, err)
	})
}
