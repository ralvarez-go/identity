package memory

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

// approvalFixture creates a pool and an application, and returns a context
// scoped to the pool.
func approvalFixture(t *testing.T) (*Store, context.Context, tenancy.Pool, tenancy.Application) {
	t.Helper()

	store := NewStore()
	ctx := context.Background()
	pool, err := store.CreatePool(ctx, tenancy.Pool{
		ID: uuid.New().String(), Code: "approve-" + uuid.New().String()[:8], Name: "Pool",
	})
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	poolCtx := scope.WithPool(ctx, pool.ID)
	app, err := store.CreateApplication(ctx, tenancy.Application{
		ID: uuid.New().String(), Code: "app-" + uuid.New().String()[:8], Name: "App", PoolID: pool.ID,
	})
	if err != nil {
		t.Fatalf("CreateApplication: %v", err)
	}

	return store, poolCtx, pool, app
}

// pendingApproval stores a pending widening of the session scope.
func pendingApproval(t *testing.T, store *Store, pool tenancy.Pool, required int) tenancy.Approval {
	t.Helper()

	a, err := store.CreateApproval(scope.WithPool(context.Background(), pool.ID), tenancy.Approval{
		ID: uuid.New().String(), PoolID: pool.ID, Operation: tenancy.ApprovalSessionScope,
		FromValue: string(tenancy.ScopeApplication), ToValue: string(tenancy.ScopePool),
		RequestedBy: uuid.New().String(), RequiredApprovals: required,
		Status: tenancy.ApprovalPending, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateApproval: %v", err)
	}

	return a
}

// TestStore_ApplyApprovalAppliesOnce proves two concurrent approvers cannot
// apply the same widening twice: the second sees the first's decision.
func TestStore_ApplyApprovalAppliesOnce(t *testing.T) {
	t.Parallel()

	store, poolCtx, pool, _ := approvalFixture(t)
	approval := pendingApproval(t, store, pool, 2)

	type result struct {
		err     error
		applied bool
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			<-start
			_, applied, err := store.ApplyApproval(poolCtx, tenancy.ApprovalVote{
				ApprovalID: approval.ID, PoolID: pool.ID,
				ActorID: uuid.New().String(), Decision: tenancy.VoteApprove,
			}, time.Now())
			results <- result{applied: applied, err: err}
		})
	}
	close(start)
	wg.Wait()
	close(results)

	appliedCount := 0
	for res := range results {
		if res.err != nil {
			t.Fatalf("ApplyApproval: %v", res.err)
		}
		if res.applied {
			appliedCount++
		}
	}
	if appliedCount != 1 {
		t.Errorf("applied %d times, want exactly one", appliedCount)
	}
	settings, err := store.GetPoolSettings(poolCtx, pool.ID)
	if err != nil || settings.SessionScope != tenancy.ScopePool {
		t.Errorf("settings = %+v, %v; want the pool scope applied", settings, err)
	}
	if _, _, err = store.ApplyApproval(poolCtx, tenancy.ApprovalVote{
		ApprovalID: approval.ID, PoolID: pool.ID,
		ActorID: uuid.New().String(), Decision: tenancy.VoteApprove,
	}, time.Now()); !errors.Is(err, tenancy.ErrApprovalNotAllowed) {
		t.Errorf("a vote after the decision = %v, want ErrApprovalNotAllowed", err)
	}
}

// TestStore_ApplyApprovalFailureLeavesNoHalfState proves a failing change
// records neither the vote nor the decision.
func TestStore_ApplyApprovalFailureLeavesNoHalfState(t *testing.T) {
	t.Parallel()

	store, poolCtx, pool, _ := approvalFixture(t)
	approval, err := store.CreateApproval(poolCtx, tenancy.Approval{
		ID: uuid.New().String(), PoolID: pool.ID,
		Operation: tenancy.ApprovalApplicationIsolated, TargetID: uuid.New().String(),
		FromValue: "true", ToValue: "false", RequestedBy: uuid.New().String(),
		RequiredApprovals: 1, Status: tenancy.ApprovalPending, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateApproval: %v", err)
	}
	actor := uuid.New().String()
	vote := tenancy.ApprovalVote{
		ApprovalID: approval.ID, PoolID: pool.ID, ActorID: actor, Decision: tenancy.VoteApprove,
	}

	if _, _, err = store.ApplyApproval(poolCtx, vote, time.Now()); !errors.Is(
		err, tenancy.ErrApplicationNotFound,
	) {
		t.Fatalf("ApplyApproval over a missing application = %v, want ErrApplicationNotFound", err)
	}
	got, err := store.GetApproval(poolCtx, approval.ID, pool.ID)
	if err != nil || got.Status != tenancy.ApprovalPending {
		t.Errorf("approval = %+v, %v; want still pending", got, err)
	}
	if n := len(store.votes[approval.ID]); n != 0 {
		t.Errorf("the failed apply recorded %d vote(s), want none", n)
	}
	// The same actor can vote again: the failed attempt did not consume it.
	if _, _, err = store.ApplyApproval(poolCtx, vote, time.Now()); !errors.Is(
		err, tenancy.ErrApplicationNotFound,
	) {
		t.Errorf("retry = %v, want the same failure, not ErrAlreadyVoted", err)
	}
}

// TestStore_ApplyApprovalRejectsExpiredAndSelfVotes covers the two refusals the
// store enforces on its own.
func TestStore_ApplyApprovalRejectsExpiredAndSelfVotes(t *testing.T) {
	t.Parallel()

	store, poolCtx, pool, _ := approvalFixture(t)
	self := pendingApproval(t, store, pool, 2)
	if _, _, err := store.ApplyApproval(poolCtx, tenancy.ApprovalVote{
		ApprovalID: self.ID, PoolID: pool.ID, ActorID: self.RequestedBy, Decision: tenancy.VoteApprove,
	}, time.Now()); !errors.Is(err, tenancy.ErrApprovalNotAllowed) {
		t.Errorf("the requester's own vote = %v, want ErrApprovalNotAllowed", err)
	}

	expired, err := store.CreateApproval(poolCtx, tenancy.Approval{
		ID: uuid.New().String(), PoolID: pool.ID, Operation: tenancy.ApprovalSessionScope,
		FromValue: string(tenancy.ScopeApplication), ToValue: string(tenancy.ScopePool),
		RequestedBy: uuid.New().String(), RequiredApprovals: 1,
		Status: tenancy.ApprovalPending, ExpiresAt: time.Now().Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateApproval: %v", err)
	}
	if _, _, err = store.ApplyApproval(poolCtx, tenancy.ApprovalVote{
		ApprovalID: expired.ID, PoolID: pool.ID, ActorID: uuid.New().String(), Decision: tenancy.VoteApprove,
	}, time.Now()); !errors.Is(err, tenancy.ErrApprovalNotAllowed) {
		t.Errorf("an expired vote = %v, want ErrApprovalNotAllowed", err)
	}
	got, err := store.GetApproval(poolCtx, expired.ID, pool.ID)
	if err != nil || got.Status != tenancy.ApprovalExpired {
		t.Errorf("expired approval = %+v, %v; want expired", got, err)
	}
}
