package identity

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/tokenhash"
	"go.ralva.dev/identity/v3/user"
)

const (
	tokenPoolA = "00000000-0000-7000-8000-0000000000aa"
	tokenPoolB = "00000000-0000-7000-8000-0000000000bb"
)

type (
	// ottMem is an in-memory auth.OTTStore.
	ottMem struct {
		byHash map[string]auth.OneTimeToken
		mu     sync.Mutex
	}

	// revokeAllStub only counts the session wipes a reset or an email change triggers.
	revokeAllStub struct {
		auth.AccessTokenStore
		auth.RefreshTokenStore

		wiped []string
	}

	plainHasher struct{ auth.PasswordHasher }

	// poolKit is the real auth.Service and the real pool-scoped user lookup over in-memory stores, with a user in
	// pool A. Calls are scoped with inA / inB.
	poolKit struct {
		app   *Service
		store *flowStore
		otts  *ottMem
		wipes *revokeAllStub
		alice user.User
	}
)

func (o *ottMem) SaveOTT(_ context.Context, t auth.OneTimeToken) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.byHash[t.Hash] = t

	return nil
}

func (o *ottMem) FindOTTByHash(_ context.Context, hash string, kind auth.OTTKind) (auth.OneTimeToken, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	t, ok := o.byHash[hash]
	if !ok || t.Kind != kind {
		return auth.OneTimeToken{}, auth.ErrNotFound
	}

	return t, nil
}

func (o *ottMem) MarkOTTUsed(_ context.Context, id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for h, t := range o.byHash {
		if t.ID == id && t.UsedAt == nil {
			now := time.Now()
			t.UsedAt = &now
			o.byHash[h] = t

			return nil
		}
	}

	return auth.ErrTokenUsed
}

func (o *ottMem) spent(raw string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.byHash[tokenhash.Sum(raw)].UsedAt != nil
}

func (r *revokeAllStub) RevokeAllAccessTokens(_ context.Context, userID string) error {
	r.wiped = append(r.wiped, userID)

	return nil
}

func (r *revokeAllStub) RevokeAllRefreshTokens(context.Context, string) error {
	return nil
}

func (plainHasher) Hash(plain string) (string, error) {
	return "h:" + plain, nil
}

func newPoolKit(t *testing.T) *poolKit {
	t.Helper()

	k := newFlowKit(Config{})
	wipes := &revokeAllStub{}
	otts := &ottMem{byHash: map[string]auth.OneTimeToken{}}
	authn := auth.NewService(
		wipes, wipes, otts, nil, nil, nil, nil, nil, nil, nil, plainHasher{}, userLookupFrom(k.users, nil),
		nil, nil, nil, nil, auth.Config{},
	)
	k.app.authn = authn
	alice := k.seedUser(t, "alice@example.com", user.StatusPending)
	alice.PoolID = tokenPoolA
	k.store.rows[alice.ID] = alice

	return &poolKit{
		app: k.app, store: k.store, otts: otts, wipes: wipes, alice: alice,
	}
}

func (k *poolKit) inA() context.Context {
	return scope.WithPool(context.Background(), tokenPoolA)
}

func (k *poolKit) inB() context.Context {
	return scope.WithPool(context.Background(), tokenPoolB)
}

func (k *poolKit) issue(t *testing.T, kind auth.OTTKind) string {
	t.Helper()

	raw, err := k.app.authn.IssueOTT(k.inA(), k.alice.ID, kind, time.Hour)
	require.NoError(t, err)

	return raw
}

// TestVerifyEmail_AnotherPoolsTokenIsAsGoodAsUnknown: a caller scoped to pool B holding pool A's verification token
// gets the unknown-token answer, the token stays unspent and the account stays pending.
func TestVerifyEmail_AnotherPoolsTokenIsAsGoodAsUnknown(t *testing.T) {
	t.Parallel()
	k := newPoolKit(t)
	raw := k.issue(t, auth.OTTEmailVerification)

	unknown := k.app.VerifyEmail(k.inB(), "never-issued")
	cross := k.app.VerifyEmail(k.inB(), raw)
	require.ErrorIs(t, unknown, auth.ErrTokenInvalid)
	require.ErrorIs(t, cross, auth.ErrTokenInvalid)
	require.EqualError(t, cross, unknown.Error())
	require.False(t, k.otts.spent(raw), "the token was spent")
	require.Equal(t, user.StatusPending, k.store.rows[k.alice.ID].Status)

	require.NoError(t, k.app.VerifyEmail(k.inA(), raw))
	require.Equal(t, user.StatusActive, k.store.rows[k.alice.ID].Status)
}

func TestResetPassword_AnotherPoolsTokenIsAsGoodAsUnknown(t *testing.T) {
	t.Parallel()
	k := newPoolKit(t)
	raw := k.issue(t, auth.OTTPasswordReset)
	before := k.store.rows[k.alice.ID].PasswordHash
	const newPassword = "a-long-new-password"

	unknown := k.app.ResetPassword(k.inB(), "never-issued", newPassword)
	cross := k.app.ResetPassword(k.inB(), raw, newPassword)
	require.ErrorIs(t, unknown, auth.ErrTokenInvalid)
	require.ErrorIs(t, cross, auth.ErrTokenInvalid)
	require.EqualError(t, cross, unknown.Error())
	require.False(t, k.otts.spent(raw), "the token was spent")
	require.Equal(t, before, k.store.rows[k.alice.ID].PasswordHash, "the password was changed")
	require.Empty(t, k.wipes.wiped, "sessions were revoked")

	require.NoError(t, k.app.ResetPassword(k.inA(), raw, newPassword))
	require.Equal(t, "h:"+newPassword, k.store.rows[k.alice.ID].PasswordHash)
	require.Equal(t, []string{k.alice.ID}, k.wipes.wiped)
}

func TestConfirmEmailChange_AnotherPoolsTokenIsAsGoodAsUnknown(t *testing.T) {
	t.Parallel()
	k := newPoolKit(t)
	const newAddr = "alice-new@example.com"
	require.NoError(t, k.app.users.RequestEmailChange(k.inA(), k.alice.ID, newAddr))
	issuer, ok := k.app.authn.(boundOTTIssuer)
	require.True(t, ok)
	raw, err := issuer.IssueBoundOTT(k.inA(), k.alice.ID, auth.OTTEmailChange, time.Hour, newAddr)
	require.NoError(t, err)

	unknown := k.app.ConfirmEmailChange(k.inB(), "never-issued")
	cross := k.app.ConfirmEmailChange(k.inB(), raw)
	require.ErrorIs(t, unknown, auth.ErrTokenInvalid)
	require.ErrorIs(t, cross, auth.ErrTokenInvalid)
	require.EqualError(t, cross, unknown.Error())
	require.False(t, k.otts.spent(raw), "the token was spent")
	require.Equal(t, "alice@example.com", k.store.rows[k.alice.ID].Email.String(), "the email was swapped")
	require.Empty(t, k.wipes.wiped, "sessions were revoked")

	require.NoError(t, k.app.ConfirmEmailChange(k.inA(), raw))
	require.Equal(t, newAddr, k.store.rows[k.alice.ID].Email.String())
}

func TestOneTimeTokens_UnscopedCallsActInTheDefaultPool(t *testing.T) {
	t.Parallel()
	k := newPoolKit(t)
	bob := k.alice
	bob.PoolID = ""
	k.store.rows[bob.ID] = bob
	raw, err := k.app.authn.IssueOTT(t.Context(), bob.ID, auth.OTTEmailVerification, time.Hour)
	require.NoError(t, err)

	// A single-pool caller never scopes a call and its users carry the default pool (or none): nothing changes.
	require.NoError(t, k.app.VerifyEmail(t.Context(), raw))
	require.False(t, errors.Is(k.app.VerifyEmail(t.Context(), raw), auth.ErrTokenInvalid))
}
