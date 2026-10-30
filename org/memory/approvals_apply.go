package memory

import (
	"context"
	"time"

	"github.com/ralvarezdev/identity/v2/org"
)

// Store implements the atomic approval apply as well as ApprovalStore.
var _ org.ApprovalApplier = (*Store)(nil)

// ApplyApproval implements org.ApprovalApplier. The whole operation runs
// under the store's lock, so a vote, the change it authorizes and the decision
// are one step: a failure while applying leaves no vote behind, and two
// approvers cannot apply the same widening twice.
func (s *Store) ApplyApproval(
	ctx context.Context, v org.ApprovalVote, at time.Time,
) (org.Approval, bool, error) {
	if _, err := s.pool(ctx); err != nil {
		return org.Approval{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[v.ApprovalID]
	if !ok || a.PoolID != v.PoolID {
		return org.Approval{}, false, org.ErrApprovalNotFound
	}
	if a.Status != org.ApprovalPending {
		return a, false, org.ErrApprovalNotAllowed
	}
	if !at.Before(a.ExpiresAt) {
		a.Status = org.ApprovalExpired
		a.DecidedAt = &at
		s.approvals[a.ID] = a

		return a, false, org.ErrApprovalNotAllowed
	}
	if v.ActorID != "" && v.ActorID == a.RequestedBy {
		return a, false, org.ErrApprovalNotAllowed
	}
	if s.votes[a.ID] == nil {
		s.votes[a.ID] = map[string]org.ApprovalVote{}
	}
	if _, voted := s.votes[a.ID][v.ActorID]; voted {
		return a, false, org.ErrAlreadyVoted
	}

	votes := 0
	for _, vote := range s.votes[a.ID] {
		if vote.Decision == org.VoteApprove {
			votes++
		}
	}
	apply := v.Decision == org.VoteApprove && votes+1 >= a.RequiredApprovals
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
	case v.Decision == org.VoteReject:
		// One rejection closes the request and applies nothing.
		a.Status = org.ApprovalRejected
		a.DecidedAt = &at
		s.approvals[a.ID] = a

		return a, false, nil
	case !apply:
		return a, false, nil
	}
	a.Status = org.ApprovalApproved
	a.DecidedAt = &at
	s.approvals[a.ID] = a

	return a, true, nil
}

// applyApprovalChange applies the widening a. Callers hold the lock.
func (s *Store) applyApprovalChange(a org.Approval) error {
	switch a.Operation {
	case org.ApprovalSessionScope, org.ApprovalPATScopeMax:
		if _, ok := s.pools[a.PoolID]; !ok {
			return org.ErrPoolNotFound
		}
		settings, ok := s.settings[a.PoolID]
		if !ok {
			settings = org.PoolSettings{
				SessionScope: org.ScopeApplication,
				PATScopeMax:  org.ScopeApplication,
			}
		}
		if a.Operation == org.ApprovalSessionScope {
			settings.SessionScope = org.Scope(a.ToValue)
		} else {
			settings.PATScopeMax = org.Scope(a.ToValue)
		}
		s.settings[a.PoolID] = settings
	case org.ApprovalApplicationIsolated:
		app, ok := s.apps[a.TargetID]
		if !ok || app.deleted || app.app.PoolID != a.PoolID {
			return org.ErrApplicationNotFound
		}
		app.app.Isolated = false
		s.apps[a.TargetID] = app
	default:
		return org.ErrApprovalNotAllowed
	}

	return nil
}
