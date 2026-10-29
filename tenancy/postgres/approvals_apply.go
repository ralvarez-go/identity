package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/tenancy"
	tdb "github.com/ralvarezdev/identity/v2/tenancy/postgres/db"
)

// Store implements the atomic approval apply as well as ApprovalStore.
var _ tenancy.ApprovalApplier = (*Store)(nil)

// ApplyApproval implements tenancy.ApprovalApplier. The request row is locked
// first, so concurrent approvers serialize: the second sees the vote and the
// decision the first committed. The vote, the pool or application change and
// the decision commit together, and a failure rolls all of them back.
func (s *Store) ApplyApproval(
	ctx context.Context, v tenancy.ApprovalVote, at time.Time,
) (tenancy.Approval, bool, error) {
	var (
		approval tenancy.Approval
		applied  bool
		expired  bool
	)
	run := func(ctx context.Context) error {
		row, err := s.q.GetApprovalForUpdate(ctx, tdb.GetApprovalForUpdateParams{
			ID: v.ApprovalID, PoolID: v.PoolID,
		})
		if err != nil {
			return mapMissing(err, tenancy.ErrApprovalNotFound, "postgres: lock approval")
		}
		a := toApproval(row)
		approval = a
		switch {
		case a.Status != tenancy.ApprovalPending:
			return tenancy.ErrApprovalNotAllowed
		case !at.Before(a.ExpiresAt):
			n, decideErr := s.q.DecideApproval(ctx, tdb.DecideApprovalParams{
				ID: a.ID, PoolID: a.PoolID, Status: string(tenancy.ApprovalExpired),
				DecidedAt: pgkit.Timestamptz(at),
			})
			if decideErr != nil {
				return fmt.Errorf("postgres: expire approval: %w", decideErr)
			}
			if n == 0 {
				return tenancy.ErrApprovalNotAllowed
			}
			approval.Status = tenancy.ApprovalExpired
			approval.DecidedAt = &at
			expired = true

			return nil
		case v.ActorID != "" && v.ActorID == a.RequestedBy:
			return tenancy.ErrApprovalNotAllowed
		}

		n, err := s.q.InsertApprovalVote(ctx, tdb.InsertApprovalVoteParams{
			ApprovalID: v.ApprovalID, PoolID: v.PoolID, ActorID: v.ActorID, Decision: string(v.Decision),
		})
		if err != nil {
			return fmt.Errorf("postgres: apply approval vote: %w", err)
		}
		if n == 0 {
			return tenancy.ErrAlreadyVoted
		}
		votes, err := s.q.CountApproveVotes(ctx, tdb.CountApproveVotesParams{
			ApprovalID: v.ApprovalID, PoolID: v.PoolID,
		})
		if err != nil {
			return fmt.Errorf("postgres: count approval votes: %w", err)
		}
		if v.Decision != tenancy.VoteApprove {
			n, err = s.q.DecideApproval(ctx, tdb.DecideApprovalParams{
				ID: a.ID, PoolID: a.PoolID, Status: string(tenancy.ApprovalRejected),
				DecidedAt: pgkit.Timestamptz(at),
			})
			if err != nil {
				return fmt.Errorf("postgres: reject approval: %w", err)
			}
			if n == 0 {
				return tenancy.ErrApprovalNotAllowed
			}
			a.Status = tenancy.ApprovalRejected
			a.DecidedAt = &at
			approval = a

			return nil
		}
		if int(votes) < a.RequiredApprovals {
			return nil
		}
		if applyErr := s.applyApprovalChange(ctx, a); applyErr != nil {
			return applyErr
		}
		n, err = s.q.DecideApproval(ctx, tdb.DecideApprovalParams{
			ID: a.ID, PoolID: a.PoolID, Status: string(tenancy.ApprovalApproved),
			DecidedAt: pgkit.Timestamptz(at),
		})
		if err != nil {
			return fmt.Errorf("postgres: decide approval: %w", err)
		}
		if n == 0 {
			return tenancy.ErrApprovalNotAllowed
		}
		a.Status = tenancy.ApprovalApproved
		a.DecidedAt = &at
		approval = a
		applied = true

		return nil
	}

	var err error
	if s.transactor != nil {
		err = s.transactor.WithinTx(ctx, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return tenancy.Approval{}, false, err
	}
	if expired {
		return approval, false, tenancy.ErrApprovalNotAllowed
	}

	return approval, applied, nil
}

// applyApprovalChange writes the change the request authorizes.
func (s *Store) applyApprovalChange(ctx context.Context, a tenancy.Approval) error {
	switch a.Operation {
	case tenancy.ApprovalSessionScope, tenancy.ApprovalPATScopeMax:
		settings, err := s.GetPoolSettings(ctx, a.PoolID)
		if err != nil {
			return fmt.Errorf("postgres: apply approval: %w", err)
		}
		if a.Operation == tenancy.ApprovalSessionScope {
			settings.SessionScope = tenancy.Scope(a.ToValue)
		} else {
			settings.PATScopeMax = tenancy.Scope(a.ToValue)
		}
		if err = s.UpdatePoolSettings(ctx, a.PoolID, settings); err != nil {
			return fmt.Errorf("postgres: apply approval: %w", err)
		}
	case tenancy.ApprovalApplicationIsolated:
		if err := s.UpdateApplicationPolicy(ctx, a.TargetID, a.PoolID, false); err != nil {
			return fmt.Errorf("postgres: apply approval: %w", err)
		}
	default:
		return tenancy.ErrApprovalNotAllowed
	}

	return nil
}
