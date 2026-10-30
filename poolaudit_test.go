package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

const auditedPool = "00000000-0000-7000-8000-0000000000e1"

// poolEvents is a recorder that keeps the pool each event was written in.
type poolEvents struct {
	err    error
	events []auth.AuditEvent
	pools  []string
}

func (r *poolEvents) RecordAudit(ctx context.Context, e auth.AuditEvent) error {
	r.events = append(r.events, e)
	r.pools = append(r.pools, scope.Pool(ctx))

	return r.err
}

func TestPoolAuditor_recordsTheLifecycleInTheAffectedPool(t *testing.T) {
	t.Parallel()
	rec := &poolEvents{}
	auditor := identity.NewPoolAuditor(
		rec,
		identity.WithPoolAuditActor(func(context.Context) string { return "operator-1" }),
	)

	// The platform call carries no pool; the event must still land in the suspended pool.
	auditor.AuditPool(context.Background(), "pool.suspend", auditedPool, map[string]any{"reason": "billing"})

	require.Len(t, rec.events, 1)
	got := rec.events[0]
	require.Equal(t, "pool.suspend", got.Action)
	require.Equal(t, auth.AuditSuccess, got.Outcome)
	require.Equal(t, auditedPool, got.TargetID)
	require.Equal(t, "operator-1", got.ActorID)
	require.Equal(t, "billing", got.Detail["reason"])
	require.Equal(t, auditedPool, rec.pools[0])
}

func TestPoolAuditor_withoutAnActorLeavesItEmpty(t *testing.T) {
	t.Parallel()
	rec := &poolEvents{}
	identity.NewPoolAuditor(rec).
		AuditPool(context.Background(), "pool.resume", auditedPool, map[string]any{"reason": ""})

	require.Len(t, rec.events, 1)
	require.Empty(t, rec.events[0].ActorID)
}

func TestPoolAuditor_isBestEffort(t *testing.T) {
	t.Parallel()
	rec := &poolEvents{err: errors.New("audit store down")}
	auditor := identity.NewPoolAuditor(rec)

	require.NotPanics(t, func() { auditor.AuditPool(context.Background(), "pool.suspend", auditedPool, nil) })
	// A nil recorder is a no-op, so a deployment without an audit store wires nothing.
	require.NotPanics(t, func() {
		identity.NewPoolAuditor(nil).AuditPool(context.Background(), "pool.suspend", auditedPool, nil)
	})
}

func TestPoolAuditor_doesNotShareTheCallersDetail(t *testing.T) {
	t.Parallel()
	rec := &poolEvents{}
	detail := map[string]any{"reason": "x"}
	identity.NewPoolAuditor(rec).AuditPool(context.Background(), "pool.suspend", auditedPool, detail)
	detail["reason"] = "changed after the call"

	require.Equal(t, "x", rec.events[0].Detail["reason"], "the event keeps its own copy")
}
