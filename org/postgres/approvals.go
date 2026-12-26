package postgres

import (
	"context"
	"fmt"
	"time"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/org"
	tdb "go.ralva.dev/identity/v3/org/postgres/db"
)

// CreateApproval implements org.ApprovalStore.
func (s *Store) CreateApproval(ctx context.Context, a org.Approval) (org.Approval, error) {
	var target *string
	if a.TargetID != "" {
		target = &a.TargetID
	}
	requiredApprovals, err := checkedInt32(a.RequiredApprovals, "required_approvals")
	if err != nil {
		return org.Approval{}, err
	}
	row, err := s.q.InsertApproval(ctx, tdb.InsertApprovalParams{
		ID:                a.ID,
		PoolID:            a.PoolID,
		Operation:         string(a.Operation),
		TargetID:          postgres.OptUUID(target),
		FromValue:         a.FromValue,
		ToValue:           a.ToValue,
		RequestedBy:       a.RequestedBy,
		RequiredApprovals: requiredApprovals,
		ExpiresAt:         postgres.Timestamptz(a.ExpiresAt),
	})
	if err != nil {
		return org.Approval{}, fmt.Errorf("postgres: create approval: %w", err)
	}

	return toApproval(row), nil
}

// GetApproval implements org.ApprovalStore.
func (s *Store) GetApproval(ctx context.Context, id, poolID string) (org.Approval, error) {
	row, err := s.q.GetApproval(ctx, tdb.GetApprovalParams{ID: id, PoolID: poolID})
	if err != nil {
		return org.Approval{}, mapMissing(err, org.ErrApprovalNotFound, "postgres: get approval")
	}

	return toApproval(row), nil
}

// ListApprovals implements org.ApprovalStore.
func (s *Store) ListApprovals(
	ctx context.Context, poolID string, status org.ApprovalStatus,
) ([]org.Approval, error) {
	rows, err := s.q.ListApprovals(ctx, tdb.ListApprovalsParams{
		PoolID: poolID, Status: string(status),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list approvals: %w", err)
	}
	out := make([]org.Approval, len(rows))
	for i, row := range rows {
		out[i] = toApproval(row)
	}

	return out, nil
}

// AddVote implements org.ApprovalStore.
func (s *Store) AddVote(ctx context.Context, v org.ApprovalVote) (int, error) {
	n, err := s.q.InsertApprovalVote(ctx, tdb.InsertApprovalVoteParams{
		ApprovalID: v.ApprovalID, PoolID: v.PoolID, ActorID: v.ActorID, Decision: string(v.Decision),
	})
	if err != nil {
		return 0, fmt.Errorf("postgres: add approval vote: %w", err)
	}
	if n == 0 {
		return 0, org.ErrAlreadyVoted
	}
	approvals, err := s.q.CountApproveVotes(ctx, tdb.CountApproveVotesParams{
		ApprovalID: v.ApprovalID, PoolID: v.PoolID,
	})
	if err != nil {
		return 0, fmt.Errorf("postgres: count approval votes: %w", err)
	}

	return int(approvals), nil
}

// DecideApproval implements org.ApprovalStore.
func (s *Store) DecideApproval(
	ctx context.Context, id, poolID string, status org.ApprovalStatus, at time.Time,
) error {
	n, err := s.q.DecideApproval(ctx, tdb.DecideApprovalParams{
		ID: id, PoolID: poolID, Status: string(status), DecidedAt: postgres.Timestamptz(at),
	})
	if err != nil {
		return fmt.Errorf("postgres: decide approval: %w", err)
	}
	if n == 0 {
		return org.ErrApprovalNotAllowed
	}

	return nil
}
