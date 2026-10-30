package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

// Store implements the atomic approval apply as well as ApprovalStore.
var _ org.ApprovalApplier = (*Store)(nil)

// ApplyApproval implements org.ApprovalApplier. The request row is locked
// first, so concurrent approvers serialize: the second sees the vote and the
// decision the first committed. The vote, the pool or application change and
// the decision commit together, and a failure rolls all of them back.
func (s *Store) ApplyApproval(
	ctx context.Context, v org.ApprovalVote, at time.Time,
) (org.Approval, bool, error) {
	var (
		approval org.Approval
		applied  bool
		expired  bool
	)
	run := func(ctx context.Context) error {
		row, err := s.q.GetApprovalForUpdate(ctx, tdb.GetApprovalForUpdateParams{
			ID: v.ApprovalID, PoolID: v.PoolID,
		})
		if err != nil {
			return mapMissing(err, org.ErrApprovalNotFound, "postgres: lock approval")
		}
		a := toApproval(row)
		approval = a
		switch {
		case a.Status != org.ApprovalPending:
			return org.ErrApprovalNotAllowed
		case !at.Before(a.ExpiresAt):
			n, decideErr := s.q.DecideApproval(ctx, tdb.DecideApprovalParams{
				ID: a.ID, PoolID: a.PoolID, Status: string(org.ApprovalExpired),
				DecidedAt: pgkit.Timestamptz(at),
			})
			if decideErr != nil {
				return fmt.Errorf("postgres: expire approval: %w", decideErr)
			}
			if n == 0 {
				return org.ErrApprovalNotAllowed
			}
			approval.Status = org.ApprovalExpired
			approval.DecidedAt = &at
			expired = true

			return nil
		case v.ActorID != "" && v.ActorID == a.RequestedBy:
			return org.ErrApprovalNotAllowed
		}

		n, err := s.q.InsertApprovalVote(ctx, tdb.InsertApprovalVoteParams{
			ApprovalID: v.ApprovalID, PoolID: v.PoolID, ActorID: v.ActorID, Decision: string(v.Decision),
		})
		if err != nil {
			return fmt.Errorf("postgres: apply approval vote: %w", err)
		}
		if n == 0 {
			return org.ErrAlreadyVoted
		}
		votes, err := s.q.CountApproveVotes(ctx, tdb.CountApproveVotesParams{
			ApprovalID: v.ApprovalID, PoolID: v.PoolID,
		})
		if err != nil {
			return fmt.Errorf("postgres: count approval votes: %w", err)
		}
		if v.Decision != org.VoteApprove {
			n, err = s.q.DecideApproval(ctx, tdb.DecideApprovalParams{
				ID: a.ID, PoolID: a.PoolID, Status: string(org.ApprovalRejected),
				DecidedAt: pgkit.Timestamptz(at),
			})
			if err != nil {
				return fmt.Errorf("postgres: reject approval: %w", err)
			}
			if n == 0 {
				return org.ErrApprovalNotAllowed
			}
			a.Status = org.ApprovalRejected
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
			ID: a.ID, PoolID: a.PoolID, Status: string(org.ApprovalApproved),
			DecidedAt: pgkit.Timestamptz(at),
		})
		if err != nil {
			return fmt.Errorf("postgres: decide approval: %w", err)
		}
		if n == 0 {
			return org.ErrApprovalNotAllowed
		}
		a.Status = org.ApprovalApproved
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
		return org.Approval{}, false, err
	}
	if expired {
		return approval, false, org.ErrApprovalNotAllowed
	}

	return approval, applied, nil
}

// applyApprovalChange writes the change the request authorizes.
func (s *Store) applyApprovalChange(ctx context.Context, a org.Approval) error {
	switch a.Operation {
	case org.ApprovalSessionScope, org.ApprovalPATScopeMax:
		settings, err := s.GetPoolSettings(ctx, a.PoolID)
		if err != nil {
			return fmt.Errorf("postgres: apply approval: %w", err)
		}
		if a.Operation == org.ApprovalSessionScope {
			settings.SessionScope = org.Scope(a.ToValue)
		} else {
			settings.PATScopeMax = org.Scope(a.ToValue)
		}
		if err = s.UpdatePoolSettings(ctx, a.PoolID, settings); err != nil {
			return fmt.Errorf("postgres: apply approval: %w", err)
		}
	case org.ApprovalApplicationIsolated:
		if err := s.UpdateApplicationPolicy(ctx, a.TargetID, a.PoolID, false); err != nil {
			return fmt.Errorf("postgres: apply approval: %w", err)
		}
	default:
		return org.ErrApprovalNotAllowed
	}

	return nil
}
