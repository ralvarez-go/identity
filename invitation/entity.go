// Package invitation models pending user invitations — emailed onboarding links
// that let a brand-new user set their password and join an application without
// creating a row in users until the invitation is accepted.
//
// Only the SHA-256 hash of the raw invitation token is ever persisted.
package invitation

import (
	"slices"
	"strings"
	"time"
)

// Status describes the lifecycle state of an invitation.
type Status string

const (
	// StatusPending is an invitation that has not been accepted, revoked, or expired.
	StatusPending Status = "pending"
	// StatusAccepted is an invitation whose recipient created their account.
	StatusAccepted Status = "accepted"
	// StatusRevoked is an invitation canceled by an administrator before acceptance.
	StatusRevoked Status = "revoked"
	// StatusExpired is a pending invitation whose ExpiresAt has passed.
	StatusExpired Status = "expired"
)

// Invitation is one invitation record scoped to a pool and application.
// The raw token is never part of it — only TokenHash is persisted.
type Invitation struct {
	ExpiresAt      time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
	AcceptedAt     *time.Time
	RevokedAt      *time.Time
	ID             string
	PoolID         string
	AppID          string
	Email          string
	Name           string
	TokenHash      string
	InvitedBy      string
	AcceptedUserID string
	RoleIDs        []string
}

// EffectiveStatus returns the invitation's lifecycle state as of now.
func (inv Invitation) EffectiveStatus(now time.Time) Status {
	switch {
	case inv.AcceptedAt != nil:
		return StatusAccepted
	case inv.RevokedAt != nil:
		return StatusRevoked
	case !now.Before(inv.ExpiresAt):
		return StatusExpired
	default:
		return StatusPending
	}
}

// Check verifies that the invitation can be accepted at now.
func (inv Invitation) Check(now time.Time) error {
	switch inv.EffectiveStatus(now) {
	case StatusAccepted:
		return ErrAlreadyAccepted
	case StatusRevoked:
		return ErrRevoked
	case StatusExpired:
		return ErrExpired
	default:
		return nil
	}
}

// Clone returns a copy of inv with RoleIDs copied so callers cannot mutate
// internal store state.
func (inv Invitation) Clone() Invitation {
	inv.RoleIDs = slices.Clone(inv.RoleIDs)
	return inv
}

// CanonicalEmail trims and lowercases an email address.
func CanonicalEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// ListFilter narrows List queries. A zero value returns every invitation.
type ListFilter struct {
	Status Status
}
