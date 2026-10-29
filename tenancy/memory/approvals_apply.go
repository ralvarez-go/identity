package memory

import (
	"context"
	"time"

	"github.com/ralvarezdev/identity/v2/tenancy"
)

// Store implements the atomic approval apply as well as ApprovalStore.
var _ tenancy.ApprovalApplier = (*Store)(nil)

// ApplyApproval implements tenancy.ApprovalApplier. The whole operation runs
// under the store's lock, so a vote, the change it authorizes and the decision
// are one step: a failure while applying leaves no vote behind, and two
// approvers cannot apply the same widening twice.
func (s *Store) ApplyApproval(
	ctx context.Context, v tenancy.ApprovalVote, at time.Time,
) (tenancy.Approval, bool, error) {
	if _, err := s.pool(ctx); err != nil {
		return tenancy.Approval{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[v.ApprovalID]
	if !ok || a.PoolID != v.PoolID {
		return tenancy.Approval{}, false, tenancy.ErrApprovalNotFound
	}
	if a.Status != tenancy.ApprovalPending {
		return a, false, tenancy.ErrApprovalNotAllowed
	}
	if !at.Before(a.ExpiresAt) {
		a.Status = tenancy.ApprovalExpired
		a.DecidedAt = &at
		s.approvals[a.ID] = a

		return a, false, tenancy.ErrApprovalNotAllowed
	}
	if v.ActorID != "" && v.ActorID == a.RequestedBy {
		return a, false, tenancy.ErrApprovalNotAllowed
	}
	if s.votes[a.ID] == nil {
		s.votes[a.ID] = map[string]tenancy.ApprovalVote{}
	}
	if _, voted := s.votes[a.ID][v.ActorID]; voted {
		return a, false, tenancy.ErrAlreadyVoted
	}

	votes := 0
	for _, vote := range s.votes[a.ID] {
		if vote.Decision == tenancy.VoteApprove {
			votes++
		}
	}
	apply := v.Decision == tenancy.VoteApprove && votes+1 >= a.RequiredApprovals
	if apply {
		// The change goes first: if it fails, the vote is not recorded and the
		// request stays pending for a retry.
		if err := s.applyApprovalChange(a); err != nil {
			return a, false, err
		}
	}
	v.CreatedAt = s.now()
	s.votes[a.ID][v.ActorID] = v
	switch {
	case v.Decision == tenancy.VoteReject:
		// One rejection closes the request and applies nothing.
		a.Status = tenancy.ApprovalRejected
		a.DecidedAt = &at
		s.approvals[a.ID] = a

		return a, false, nil
	case !apply:
		return a, false, nil
	}
	a.Status = tenancy.ApprovalApproved
	a.DecidedAt = &at
	s.approvals[a.ID] = a

	return a, true, nil
}

// applyApprovalChange applies the widening a. Callers hold the lock.
func (s *Store) applyApprovalChange(a tenancy.Approval) error {
	switch a.Operation {
	case tenancy.ApprovalSessionScope, tenancy.ApprovalPATScopeMax:
		if _, ok := s.pools[a.PoolID]; !ok {
			return tenancy.ErrPoolNotFound
		}
		settings, ok := s.settings[a.PoolID]
		if !ok {
			settings = tenancy.PoolSettings{
				SessionScope: tenancy.ScopeApplication,
				PATScopeMax:  tenancy.ScopeApplication,
			}
		}
		if a.Operation == tenancy.ApprovalSessionScope {
			settings.SessionScope = tenancy.Scope(a.ToValue)
		} else {
			settings.PATScopeMax = tenancy.Scope(a.ToValue)
		}
		s.settings[a.PoolID] = settings
	case tenancy.ApprovalApplicationIsolated:
		app, ok := s.apps[a.TargetID]
		if !ok || app.deleted || app.app.PoolID != a.PoolID {
			return tenancy.ErrApplicationNotFound
		}
		app.app.Isolated = false
		s.apps[a.TargetID] = app
	default:
		return tenancy.ErrApprovalNotAllowed
	}

	return nil
}
