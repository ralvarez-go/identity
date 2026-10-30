package identity

import (
	"context"
	"log/slog"
	"maps"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

// Compile-time check: the adapter is what tenancy.WithAuditor takes.
var _ tenancy.Auditor = (*PoolAuditor)(nil)

// PoolAuditor adapts an audit recorder to tenancy.Auditor: the pool lifecycle events
// (pool.suspend, pool.resume) become audit events written in the affected pool's own trail,
// whatever pool the platform call carries. It is best-effort, like every audit write in the
// library: a failing store is logged and never fails the suspension.
type PoolAuditor struct {
	recorder auth.AuditRecorder
	actor    func(context.Context) string
}

// PoolAuditorOption configures a PoolAuditor.
type PoolAuditorOption func(*PoolAuditor)

// WithPoolAuditActor names who performed the action. The library keeps no actor on the context,
// so the deployment supplies one (the administrator of the request, for example); without it
// the event has no actor.
func WithPoolAuditActor(fn func(context.Context) string) PoolAuditorOption {
	return func(a *PoolAuditor) { a.actor = fn }
}

// NewPoolAuditor returns the auditor over recorder, typically the auth store. A nil recorder
// gives an auditor that does nothing.
func NewPoolAuditor(recorder auth.AuditRecorder, opts ...PoolAuditorOption) *PoolAuditor {
	a := &PoolAuditor{recorder: recorder}
	for _, opt := range opts {
		opt(a)
	}

	return a
}

// AuditPool implements tenancy.Auditor.
func (a *PoolAuditor) AuditPool(ctx context.Context, action, poolID string, detail map[string]any) {
	if a.recorder == nil {
		return
	}
	event := auth.AuditEvent{
		Action:   action,
		Outcome:  auth.AuditSuccess,
		TargetID: poolID,
		Detail:   maps.Clone(detail),
	}
	if a.actor != nil {
		event.ActorID = a.actor(ctx)
	}
	// The event belongs to the pool it affects, not to the pool the platform call carries.
	if err := a.recorder.RecordAudit(scope.WithPool(ctx, poolID), event); err != nil {
		slog.Default().WarnContext(ctx, "identity: pool audit event not recorded",
			slog.String("action", action), slog.String("pool", poolID), slog.Any("error", err))
	}
}
