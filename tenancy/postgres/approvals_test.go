package postgres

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

const (
	// deleteApprovalsSQL, deleteApplicationsSQL and deletePoolSQL clean up the
	// rows a committed approval test created.
	deleteApprovalsSQL    = `DELETE FROM pool_setting_approvals WHERE pool_id = $1`
	deleteApplicationsSQL = `DELETE FROM applications WHERE pool_id = $1`
	deletePoolSQL         = `DELETE FROM user_pools WHERE id = $1`
	// insertDeletedApplicationSQL seeds an application that the approval can
	// name but a policy update cannot change.
	insertDeletedApplicationSQL = `INSERT INTO applications (id, code, name, pool_id, deleted_at)
		 VALUES ($1, $2, $2, $3, now())`
)

// approvalPool creates a committed pool that the test removes afterwards. The
// store opens its own transactions, so the rows cannot live in the per-test
// transaction helper.
func approvalPool(t *testing.T, store *Store) (string, context.Context) {
	t.Helper()

	ctx := context.Background()
	pool := mustPool(t, store, "ap-"+uuid.New().String()[:8])
	t.Cleanup(func() {
		_, _ = testPool.Exec(ctx, deleteApprovalsSQL, pool.ID)
		_, _ = testPool.Exec(ctx, deleteApplicationsSQL, pool.ID)
		_, _ = testPool.Exec(ctx, deletePoolSQL, pool.ID)
	})

	return pool.ID, scope.WithPool(ctx, pool.ID)
}

// softDeletedApp inserts an application in pool and soft-deletes it. The
// approval can still name it (the foreign key is satisfied), but applying a
// policy to it fails, which is what the rollback case needs.
func softDeletedApp(t *testing.T, poolID string) string {
	t.Helper()

	ctx := context.Background()
	id := uuid.New().String()
	if _, err := testPool.Exec(ctx, insertDeletedApplicationSQL,
		id, "gone-"+id[:8], poolID); err != nil {
		t.Fatalf("seed deleted application: %v", err)
	}

	return id
}

// createApproval stores one committed request.
func createApproval(
	t *testing.T, store *Store, poolID string, operation tenancy.ApprovalOperation, target string, required int,
) tenancy.Approval {
	t.Helper()

	a, err := store.CreateApproval(scope.WithPool(context.Background(), poolID), tenancy.Approval{
		ID: uuid.New().String(), PoolID: poolID, Operation: operation, TargetID: target,
		FromValue: string(tenancy.ScopeApplication), ToValue: string(tenancy.ScopePool),
		RequestedBy: uuid.New().String(), RequiredApprovals: required,
		Status: tenancy.ApprovalPending, ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateApproval: %v", err)
	}

	return a
}

// TestStore_ApplyApprovalAppliesOnce runs two approvers concurrently on the pool
// and proves the row lock serializes them.
func TestStore_ApplyApprovalAppliesOnce(t *testing.T) {
	t.Parallel()

	store := NewStore(testPool)
	poolID, poolCtx := approvalPool(t, store)
	approval := createApproval(t, store, poolID, tenancy.ApprovalSessionScope, "", 2)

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
				ApprovalID: approval.ID, PoolID: poolID,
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
	settings, err := store.GetPoolSettings(poolCtx, poolID)
	if err != nil || settings.SessionScope != tenancy.ScopePool {
		t.Errorf("settings = %+v, %v; want the pool scope applied", settings, err)
	}
}

// TestStore_ApplyApprovalFailureRollsBack proves the transaction records neither
// the vote nor the decision when the change fails.
func TestStore_ApplyApprovalFailureRollsBack(t *testing.T) {
	t.Parallel()

	store := NewStore(testPool)
	poolID, poolCtx := approvalPool(t, store)
	approval := createApproval(t, store, poolID, tenancy.ApprovalApplicationIsolated, softDeletedApp(t, poolID), 1)
	actor := uuid.New().String()

	if _, _, err := store.ApplyApproval(poolCtx, tenancy.ApprovalVote{
		ApprovalID: approval.ID, PoolID: poolID, ActorID: actor, Decision: tenancy.VoteApprove,
	}, time.Now()); !errors.Is(err, tenancy.ErrApplicationNotFound) {
		t.Fatalf("ApplyApproval over a missing application = %v, want ErrApplicationNotFound", err)
	}
	got, err := store.GetApproval(poolCtx, approval.ID, poolID)
	if err != nil || got.Status != tenancy.ApprovalPending {
		t.Errorf("approval = %+v, %v; want still pending", got, err)
	}
	var n int
	if err = testPool.QueryRow(context.Background(),
		`SELECT count(*) FROM pool_setting_approval_votes WHERE approval_id = $1`, approval.ID).Scan(&n); err != nil {
		t.Fatalf("count votes: %v", err)
	}
	if n != 0 {
		t.Errorf("the failed apply recorded %d vote(s), want none", n)
	}
	// The same actor can vote again: the rollback released the vote.
	if _, _, err = store.ApplyApproval(poolCtx, tenancy.ApprovalVote{
		ApprovalID: approval.ID, PoolID: poolID, ActorID: actor, Decision: tenancy.VoteApprove,
	}, time.Now()); !errors.Is(err, tenancy.ErrApplicationNotFound) {
		t.Errorf("retry = %v, want the same failure, not ErrAlreadyVoted", err)
	}
}
