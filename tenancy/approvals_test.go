package tenancy_test

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
	tenancymemory "github.com/ralvarezdev/identity/v2/tenancy/memory"
)

// TestWideningNeedsTheConfiguredApprovers is S10's approval flow: with two
// required approvers a widening is pending, the requester cannot approve it,
// and it applies once another administrator votes.
func TestWideningNeedsTheConfiguredApprovers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := tenancymemory.NewStore()
	svc := tenancy.NewService(store, tenancy.WithRequiredApprovals(2))
	pool, err := svc.CreatePool(ctx, "p", "Pool")
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	poolCtx := scope.WithPool(ctx, pool.ID)
	if err := svc.SetPoolAllowShared(poolCtx, pool.ID, true); err != nil {
		t.Fatalf("SetPoolAllowShared: %v", err)
	}
	requester, approver := uuid.New().String(), uuid.New().String()

	result, err := svc.UpdatePoolSettings(poolCtx, pool.ID, requester, tenancy.PoolSettings{
		SessionScope: tenancy.ScopePool,
		PATScopeMax:  tenancy.ScopeApplication,
	})
	if err != nil {
		t.Fatalf("UpdatePoolSettings: %v", err)
	}
	if result.Applied || len(result.Approvals) != 1 {
		t.Fatalf("result = %+v, want one pending approval", result)
	}
	pending := result.Approvals[0]
	if _, err := svc.ApproveSetting(poolCtx, pending.ID, requester); !errors.Is(
		err, tenancy.ErrApprovalNotAllowed,
	) {
		t.Errorf("the requester approved their own request: %v", err)
	}
	if _, err := svc.ApproveSetting(poolCtx, pending.ID, approver); err != nil {
		t.Fatalf("the first other approver: %v", err)
	}
	settings, err := store.GetPoolSettings(poolCtx, pool.ID)
	if err != nil || settings.SessionScope != tenancy.ScopeApplication {
		t.Fatalf("settings after one vote = %+v, %v; want still application", settings, err)
	}
	if _, err := svc.ApproveSetting(poolCtx, pending.ID, uuid.New().String()); err != nil {
		t.Fatalf("the second approver: %v", err)
	}
	settings, err = store.GetPoolSettings(poolCtx, pool.ID)
	if err != nil || settings.SessionScope != tenancy.ScopePool {
		t.Errorf("settings after the threshold = %+v, %v; want pool", settings, err)
	}
}

// TestNarrowingIsImmediate proves the cheap direction is not behind approvals.
func TestNarrowingIsImmediate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := tenancymemory.NewStore()
	svc := tenancy.NewService(store, tenancy.WithRequiredApprovals(2))
	pool, err := svc.CreatePool(ctx, "p", "Pool")
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	poolCtx := scope.WithPool(ctx, pool.ID)
	if err := store.UpdatePoolSettings(poolCtx, pool.ID, tenancy.PoolSettings{
		SessionScope: tenancy.ScopePool, PATScopeMax: tenancy.ScopePool, AllowShared: true,
	}); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	result, err := svc.UpdatePoolSettings(poolCtx, pool.ID, "", tenancy.PoolSettings{
		SessionScope: tenancy.ScopeApplication,
		PATScopeMax:  tenancy.ScopeApplication,
	})
	if err != nil || !result.Applied {
		t.Fatalf("narrowing = %+v, %v; want applied", result, err)
	}
}

// TestApprovalApplyIsAtomicThroughTheService proves ApproveSetting takes the
// store's atomic apply when it exists: two approvers reach the threshold and
// exactly one call reports the approved request.
func TestApprovalApplyIsAtomicThroughTheService(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := tenancymemory.NewStore()
	svc := tenancy.NewService(store, tenancy.WithRequiredApprovals(2))
	pool, err := svc.CreatePool(ctx, "p", "Pool")
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	poolCtx := scope.WithPool(ctx, pool.ID)
	if err := svc.SetPoolAllowShared(poolCtx, pool.ID, true); err != nil {
		t.Fatalf("SetPoolAllowShared: %v", err)
	}
	result, err := svc.UpdatePoolSettings(poolCtx, pool.ID, uuid.New().String(), tenancy.PoolSettings{
		SessionScope: tenancy.ScopePool,
		PATScopeMax:  tenancy.ScopeApplication,
	})
	if err != nil || len(result.Approvals) != 1 {
		t.Fatalf("UpdatePoolSettings = %+v, %v; want one approval", result, err)
	}
	pending := result.Approvals[0]

	type outcome struct {
		err      error
		approval tenancy.Approval
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			approval, approveErr := svc.ApproveSetting(poolCtx, pending.ID, uuid.New().String())
			results <- outcome{approval: approval, err: approveErr}
		}()
	}
	approved := 0
	for range 2 {
		res := <-results
		if res.err != nil {
			t.Errorf("ApproveSetting: %v", res.err)
			continue
		}
		if res.approval.Status == tenancy.ApprovalApproved {
			approved++
		}
	}
	if approved != 1 {
		t.Errorf("approved %d times, want exactly one", approved)
	}
	settings, err := store.GetPoolSettings(poolCtx, pool.ID)
	if err != nil || settings.SessionScope != tenancy.ScopePool {
		t.Errorf("settings = %+v, %v; want the change applied once", settings, err)
	}
}
