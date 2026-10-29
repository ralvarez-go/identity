package tenancy_test

import (
	"context"
	"testing"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	tenancymemory "github.com/ralvarezdev/identity/v2/tenancy/memory"
)

type countingRevoker struct {
	sharedCalls []string
	userCalls   []string
}

func (r *countingRevoker) RevokeShared(_ context.Context, poolID string) error {
	r.sharedCalls = append(r.sharedCalls, poolID)

	return nil
}

func (r *countingRevoker) RevokeUserApplication(_ context.Context, poolID, userID, appID string) error {
	r.userCalls = append(r.userCalls, poolID+"/"+userID+"/"+appID)

	return nil
}

// TestNarrowingAndMembershipRevokeCredentials is L0-8: the policy change and
// the membership loss cut the credentials instead of waiting for a TTL.
func TestNarrowingAndMembershipRevokeCredentials(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	revoker := &countingRevoker{}
	store := tenancymemory.NewStore()
	svc := tenancy.NewService(store, tenancy.WithCredentialRevoker(revoker))
	pool, err := svc.CreatePool(ctx, "p", "Pool")
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	poolCtx := scope.WithPool(ctx, pool.ID)
	app, err := svc.CreateApplication(ctx, tenancy.Application{PoolID: pool.ID, Code: "app", Name: "App"})
	if err != nil {
		t.Fatalf("CreateApplication: %v", err)
	}
	if err := store.UpdatePoolSettings(poolCtx, pool.ID, tenancy.PoolSettings{
		SessionScope: tenancy.ScopePool, PATScopeMax: tenancy.ScopePool, AllowShared: true,
	}); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	if _, err := svc.UpdatePoolSettings(poolCtx, pool.ID, "", tenancy.PoolSettings{
		SessionScope: tenancy.ScopeApplication, PATScopeMax: tenancy.ScopeApplication,
	}); err != nil {
		t.Fatalf("narrow: %v", err)
	}
	if len(revoker.sharedCalls) != 1 || revoker.sharedCalls[0] != pool.ID {
		t.Errorf("shared credentials revoked = %v, want the pool once", revoker.sharedCalls)
	}

	if _, err := svc.GrantMembership(poolCtx, "u1", app.ID, ""); err != nil {
		t.Fatalf("GrantMembership: %v", err)
	}
	if err := svc.SuspendMembership(poolCtx, "u1", app.ID); err != nil {
		t.Fatalf("SuspendMembership: %v", err)
	}
	want := pool.ID + "/u1/" + app.ID
	if len(revoker.userCalls) != 1 || revoker.userCalls[0] != want {
		t.Errorf("membership credentials revoked = %v, want %q", revoker.userCalls, want)
	}
}
