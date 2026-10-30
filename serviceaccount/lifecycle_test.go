package serviceaccount_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/serviceaccount"
	"github.com/ralvarezdev/identity/v2/serviceaccount/memory"
)

// bare hides the optional capabilities a repository may have.
type bare struct{ serviceaccount.Repository }

// clock is a settable time source.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time {
	return c.now
}

func newLifecycle(t *testing.T, opts ...serviceaccount.Option) (*serviceaccount.Service, *memory.Store, *clock) {
	t.Helper()
	clk := &clock{now: time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)}
	store := memory.NewStore()
	opts = append([]serviceaccount.Option{serviceaccount.WithClock(clk.Now)}, opts...)

	return serviceaccount.NewService(store, opts...), store, clk
}

func TestRotateWithOverlapKeepsThePreviousSecretForAWhile(t *testing.T) {
	t.Parallel()
	svc, _, clk := newLifecycle(t)
	ctx := scope.WithPool(t.Context(), poolOne)
	account, oldSecret, err := svc.Create(ctx, "app-1", "ci")
	require.NoError(t, err)

	newSecret, err := svc.RotateSecretKeepPrevious(ctx, account.ID, time.Hour)
	require.NoError(t, err)

	got, err := svc.AuthenticateDetailed(ctx, account.ClientID, newSecret)
	require.NoError(t, err)
	require.False(t, got.UsedPreviousSecret)
	got, err = svc.AuthenticateDetailed(ctx, account.ClientID, oldSecret)
	require.NoError(t, err, "the previous secret works during the overlap")
	require.True(t, got.UsedPreviousSecret, "the audit must be able to tell which secret was used")

	clk.now = clk.now.Add(time.Hour + time.Second)
	_, err = svc.Authenticate(ctx, account.ClientID, oldSecret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials, "the overlap ended")
	_, err = svc.Authenticate(ctx, account.ClientID, newSecret)
	require.NoError(t, err)
}

func TestRotateWithoutOverlapCutsTheOldSecretAtOnce(t *testing.T) {
	t.Parallel()
	svc, _, _ := newLifecycle(t)
	ctx := scope.WithPool(t.Context(), poolOne)
	account, oldSecret, err := svc.Create(ctx, "app-1", "ci")
	require.NoError(t, err)

	for name, rotate := range map[string]func() (string, error){
		"zero overlap":  func() (string, error) { return svc.RotateSecretKeepPrevious(ctx, account.ID, 0) },
		"plain rotate":  func() (string, error) { return svc.RotateSecret(ctx, account.ID) },
		"negative keep": func() (string, error) { return svc.RotateSecretKeepPrevious(ctx, account.ID, -time.Hour) },
	} {
		_, err = rotate()
		require.NoError(t, err, name)
		_, err = svc.Authenticate(ctx, account.ClientID, oldSecret)
		require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials, name)
	}
}

func TestPlainRotationEndsAnOverlapInProgress(t *testing.T) {
	t.Parallel()
	svc, _, _ := newLifecycle(t)
	ctx := scope.WithPool(t.Context(), poolOne)
	account, first, err := svc.Create(ctx, "app-1", "ci")
	require.NoError(t, err)
	_, err = svc.RotateSecretKeepPrevious(ctx, account.ID, time.Hour)
	require.NoError(t, err)

	// A leak is answered with a rotation that keeps nothing: the first secret must not survive it.
	_, err = svc.RotateSecret(ctx, account.ID)
	require.NoError(t, err)
	_, err = svc.Authenticate(ctx, account.ClientID, first)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
}

func TestRevokeAllForApplication(t *testing.T) {
	t.Parallel()
	svc, _, _ := newLifecycle(t)
	ctx := scope.WithPool(t.Context(), poolOne)
	a, secretA, _ := svc.Create(ctx, "app-1", "a")
	_, _, _ = svc.Create(ctx, "app-1", "b")
	other, secretOther, _ := svc.Create(ctx, "app-2", "c")

	n, err := svc.RevokeAllForApplication(ctx, "app-1")
	require.NoError(t, err)
	require.Equal(t, 2, n)
	_, err = svc.Authenticate(ctx, a.ClientID, secretA)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
	_, err = svc.Authenticate(ctx, other.ClientID, secretOther)
	require.NoError(t, err, "another application's account is untouched")
}

func TestPrefixAccountsMovesLegacyIdsAndKeepsTheOldOneForAWhile(t *testing.T) {
	t.Parallel()
	svc, store, clk := newLifecycle(t)
	ctx := scope.WithPool(t.Context(), poolOne)
	account, secret, err := svc.Create(ctx, "app-1", "seed")
	require.NoError(t, err)
	// An account from before the prefix: a dotless id, same secret.
	rec, err := store.GetByClientID(ctx, account.ClientID)
	require.NoError(t, err)
	rec.ID, rec.ClientID = "legacy-account", "sa_deadbeefdeadbeef"
	_, err = store.Insert(ctx, rec)
	require.NoError(t, err)

	// A dry run reports and changes nothing.
	plan, err := svc.PrefixAccounts(ctx, 24*time.Hour, true)
	require.NoError(t, err)
	require.Len(t, plan, 1)
	require.Equal(t, "sa_deadbeefdeadbeef", plan[0].OldClientID)
	pool, ok := serviceaccount.ParseClientID(plan[0].NewClientID)
	require.True(t, ok)
	require.Equal(t, poolOne, pool)
	kept, err := svc.Authenticate(ctx, "sa_deadbeefdeadbeef", secret)
	require.NoError(t, err)
	require.Equal(t, "sa_deadbeefdeadbeef", kept.ClientID, "the dry run kept the old id")

	done, err := svc.PrefixAccounts(ctx, 24*time.Hour, false)
	require.NoError(t, err)
	require.Len(t, done, 1)

	auth, err := svc.AuthenticateDetailed(ctx, done[0].NewClientID, secret)
	require.NoError(t, err)
	require.False(t, auth.UsedLegacyClientID)
	auth, err = svc.AuthenticateDetailed(ctx, "sa_deadbeefdeadbeef", secret)
	require.NoError(t, err, "the old id works until legacy_until")
	require.True(t, auth.UsedLegacyClientID, "the audit says which id the request used")
	require.Equal(t, done[0].NewClientID, auth.Account.ClientID)

	clk.now = clk.now.Add(24*time.Hour + time.Second)
	_, err = svc.Authenticate(ctx, "sa_deadbeefdeadbeef", secret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials, "the old id expired")
	_, err = svc.Authenticate(ctx, done[0].NewClientID, secret)
	require.NoError(t, err)

	again, err := svc.PrefixAccounts(ctx, 24*time.Hour, false)
	require.NoError(t, err)
	require.Empty(t, again, "running it again finds nothing to move")
}

func TestPrefixedAccountsRefuseTheOldIdWhenLegacyIsOff(t *testing.T) {
	t.Parallel()
	svc, store, _ := newLifecycle(t, serviceaccount.WithLegacyClientIDs(false))
	ctx := scope.WithPool(t.Context(), poolOne)
	account, secret, err := svc.Create(ctx, "app-1", "seed")
	require.NoError(t, err)
	rec, _ := store.GetByClientID(ctx, account.ClientID)
	rec.ID, rec.ClientID = "legacy-account", "sa_deadbeefdeadbeef"
	_, err = store.Insert(ctx, rec)
	require.NoError(t, err)
	done, err := svc.PrefixAccounts(ctx, time.Hour, false)
	require.NoError(t, err)

	_, err = svc.Authenticate(ctx, "sa_deadbeefdeadbeef", secret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
	_, err = svc.Authenticate(ctx, done[0].NewClientID, secret)
	require.NoError(t, err)
}

func TestOptionalCapabilitiesAreReported(t *testing.T) {
	t.Parallel()
	svc := serviceaccount.NewService(bare{memory.NewStore()})
	ctx := scope.WithPool(t.Context(), poolOne)
	_, err := svc.RotateSecretKeepPrevious(ctx, "x", time.Hour)
	require.ErrorIs(t, err, serviceaccount.ErrNotSupported)
	_, err = svc.RevokeAllForApplication(ctx, "app-1")
	require.ErrorIs(t, err, serviceaccount.ErrNotSupported)
	_, err = svc.PrefixAccounts(ctx, time.Hour, true)
	require.ErrorIs(t, err, serviceaccount.ErrNotSupported)
}
