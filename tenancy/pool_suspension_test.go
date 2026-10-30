package tenancy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/tenancy"
	"github.com/ralvarezdev/identity/v2/tenancy/memory"
)

const (
	suspPool  = "00000000-0000-7000-8000-0000000000c1"
	suspApp   = "00000000-0000-7000-8000-0000000000c2"
	suspUser  = "user-1"
	suspOther = "00000000-0000-7000-8000-0000000000d1"
)

// auditor records the events of the pool lifecycle.
type auditor struct{ events []string }

// poolRevoker records the pools whose credentials were cut.
type poolRevoker struct {
	err   error
	pools []string
}

func (r *poolRevoker) RevokeShared(context.Context, string) error { return nil }
func (r *poolRevoker) RevokeUserApplication(context.Context, string, string, string) error {
	return nil
}
func (r *poolRevoker) RevokePool(_ context.Context, poolID string) error {
	r.pools = append(r.pools, poolID)

	return r.err
}

func (a *auditor) AuditPool(_ context.Context, action, poolID string, detail map[string]any) {
	reason, _ := detail["reason"].(string)
	a.events = append(a.events, action+" "+poolID+" "+reason)
}

func newSuspensionRig(t *testing.T, opts ...tenancy.Option) (*tenancy.Service, *memory.Store) {
	t.Helper()
	ctx := context.Background()
	store := memory.NewStore(memory.WithRequiredPool())
	for _, p := range []string{suspPool, suspOther} {
		_, err := store.CreatePool(ctx, tenancy.Pool{ID: p, Code: "p-" + p[len(p)-2:], Name: "P"})
		require.NoError(t, err)
	}
	_, err := store.CreateApplication(
		ctx,
		tenancy.Application{ID: suspApp, Code: "shop", Name: "Shop", PoolID: suspPool},
	)
	require.NoError(t, err)

	return tenancy.NewService(store, opts...), store
}

func TestSuspendPool_blocksEntryUntilResumed(t *testing.T) {
	t.Parallel()
	svc, _ := newSuspensionRig(t)
	ctx := context.Background()

	require.NoError(t, svc.CanEnter(ctx, suspUser, suspPool, suspApp), "a live pool lets the user in")
	require.NoError(t, svc.SuspendPool(ctx, suspPool, "unpaid invoice"))

	err := svc.CanEnter(ctx, suspUser, suspPool, suspApp)
	require.ErrorIs(t, err, tenancy.ErrPoolSuspended)
	require.ErrorIs(t, err, tenancy.ErrNotPermitted, "a consumer that maps ErrNotPermitted keeps working")

	require.NoError(t, svc.ResumePool(ctx, suspPool))
	require.NoError(t, svc.CanEnter(ctx, suspUser, suspPool, suspApp))
}

func TestSuspendPool_leavesOtherPoolsAlone(t *testing.T) {
	t.Parallel()
	svc, store := newSuspensionRig(t)
	ctx := context.Background()
	_, err := store.CreateApplication(
		ctx,
		tenancy.Application{ID: "00000000-0000-7000-8000-0000000000d2", Code: "gym", Name: "Gym", PoolID: suspOther},
	)
	require.NoError(t, err)

	require.NoError(t, svc.SuspendPool(ctx, suspPool, "x"))
	require.NoError(t, svc.CanEnter(ctx, suspUser, suspOther, "00000000-0000-7000-8000-0000000000d2"))
}

func TestSuspendPool_cutsTheCredentialsOfThePool(t *testing.T) {
	t.Parallel()
	rev := &poolRevoker{}
	aud := &auditor{}
	svc, _ := newSuspensionRig(t, tenancy.WithCredentialRevoker(rev), tenancy.WithAuditor(aud))

	require.NoError(t, svc.SuspendPool(context.Background(), suspPool, "  breach  "))
	require.Equal(t, []string{suspPool}, rev.pools)
	require.Equal(
		t,
		[]string{"pool.suspend " + suspPool + " breach"},
		aud.events,
		"the reason is trimmed and the event recorded",
	)

	require.NoError(t, svc.ResumePool(context.Background(), suspPool))
	require.Equal(t, "pool.resume "+suspPool+" ", aud.events[1])
}

func TestSuspendPool_aRevokerFailureIsReportedButTheSuspensionStands(t *testing.T) {
	t.Parallel()
	rev := &poolRevoker{err: errors.New("store down")}
	svc, _ := newSuspensionRig(t, tenancy.WithCredentialRevoker(rev))
	ctx := context.Background()

	err := svc.SuspendPool(ctx, suspPool, "x")
	require.Error(t, err, "the caller must know the sweep has to run again")
	require.ErrorIs(t, svc.CanEnter(ctx, suspUser, suspPool, suspApp), tenancy.ErrPoolSuspended,
		"the gate already blocks entry, so a failed sweep does not leave the pool open")
}

func TestSuspendPool_needsAReasonAndAKnownPool(t *testing.T) {
	t.Parallel()
	svc, _ := newSuspensionRig(t)
	ctx := context.Background()

	require.ErrorIs(t, svc.SuspendPool(ctx, suspPool, "   "), tenancy.ErrSuspensionReason)
	require.ErrorIs(t, svc.SuspendPool(ctx, "00000000-0000-7000-8000-0000000000ff", "x"), tenancy.ErrPoolNotFound)
	require.NoError(t, svc.CanEnter(ctx, suspUser, suspPool, suspApp))
}

func TestSuspendPool_needsTheCapability(t *testing.T) {
	t.Parallel()
	svc := tenancy.NewService(withoutPlatform{memory.NewStore()})
	require.ErrorIs(t, svc.SuspendPool(context.Background(), suspPool, "x"), tenancy.ErrNotSupported)
	require.ErrorIs(t, svc.ResumePool(context.Background(), suspPool), tenancy.ErrNotSupported)
}
