package invitation

import "errors"

var (
	// ErrNotFound is returned when no invitation matches the id or token hash
	// within the scoped pool and application.
	ErrNotFound = errors.New("invitation: not found")

	// ErrAlreadyPending is returned when an unexpired, unrevoked, unaccepted
	// invitation already exists for the same email in the application.
	ErrAlreadyPending = errors.New("invitation: already pending for email")

	// ErrAlreadyAccepted is returned when trying to accept, resend, or revoke
	// an invitation that has already been accepted.
	ErrAlreadyAccepted = errors.New("invitation: already accepted")

	// ErrRevoked is returned when trying to accept or resend a revoked invitation.
	ErrRevoked = errors.New("invitation: revoked")

	// ErrExpired is returned when trying to accept an expired invitation.
	ErrExpired = errors.New("invitation: expired")

	// ErrInvalidEmail is returned when the invitation email is empty or malformed.
	ErrInvalidEmail = errors.New("invitation: invalid email")

	// ErrInvalidRoleID is returned when a pre-assigned role ID is blank or malformed.
	ErrInvalidRoleID = errors.New("invitation: invalid role id")
)
