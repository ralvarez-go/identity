package postgres_test

import (
	"context"
	"testing"

	"github.com/ralvarezdev/identity/v2"
	"github.com/ralvarezdev/identity/v2/auth"
	authpg "github.com/ralvarezdev/identity/v2/auth/postgres"
	"github.com/ralvarezdev/identity/v2/internal/testhelper"
	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	tenancypg "github.com/ralvarezdev/identity/v2/tenancy/postgres"
)

// TestIntegrationPoolSuspensionIsAudited: suspending and resuming a pool leaves two events in that
// pool's own audit trail, with the reason and the actor the deployment names.
func TestIntegrationPoolSuspensionIsAudited(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	authStore := authpg.NewStore(testPool)
	svc := tenancy.NewService(
		tenancypg.NewStore(testPool),
		tenancy.WithAuditor(identity.NewPoolAuditor(authStore, identity.WithPoolAuditActor(
			func(context.Context) string { return "00000000-0000-7000-8000-0000000000aa" },
		))),
	)
	pool := testhelper.NewPool(t, testPool)

	if err := svc.SuspendPool(ctx, pool, "billing"); err != nil {
		t.Fatalf("SuspendPool: %v", err)
	}
	if err := svc.ResumePool(ctx, pool); err != nil {
		t.Fatalf("ResumePool: %v", err)
	}

	events, err := authStore.ListAudit(scope.WithPool(ctx, pool), auth.AuditFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	actions := map[string]auth.AuditEvent{}
	for _, e := range events {
		actions[e.Action] = e
	}
	suspend, resume := actions["pool.suspend"], actions["pool.resume"]
	if suspend.TargetID != pool || suspend.Detail["reason"] != "billing" || suspend.ActorID == "" {
		t.Errorf("pool.suspend = %+v, want the pool, the reason and the actor", suspend)
	}
	if resume.TargetID != pool {
		t.Errorf("pool.resume = %+v, want the pool", resume)
	}
}
