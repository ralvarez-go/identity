package tenancy

import "errors"

var (
	// ErrPoolNotFound is returned when no live pool matches.
	ErrPoolNotFound = errors.New("tenancy: pool not found")
	// ErrPoolSuspended is returned (joined with ErrNotPermitted) when a user of a suspended
	// pool tries to enter.
	ErrPoolSuspended = errors.New("tenancy: pool is suspended")
	// ErrPlatformRoleRequired is returned when the database refuses a change to a column that
	// belongs to the platform (the suspension of a pool, its sharing ceiling) because the
	// connecting role is neither a superuser nor a role with BYPASSRLS.
	ErrPlatformRoleRequired = errors.New("tenancy: this change needs the platform role")
	// ErrSuspensionReason is returned when a pool is suspended without a reason.
	ErrSuspensionReason = errors.New("tenancy: a suspension needs a reason")
	// ErrPoolCodeTaken is returned when a live pool already uses the code.
	ErrPoolCodeTaken = errors.New("tenancy: pool code already in use")
	// ErrPoolInUse is returned when deleting a pool that live users or
	// applications still reference.
	ErrPoolInUse = errors.New("tenancy: pool still has users or applications")
	// ErrApplicationNotFound is returned when no live application matches.
	ErrApplicationNotFound = errors.New("tenancy: application not found")
	// ErrApplicationDeleted is returned by the platform lookup when the row
	// exists but was soft-deleted.
	ErrApplicationDeleted = errors.New("tenancy: application was deleted")
	// ErrApplicationMismatch is wrapped by Application.Verify when the row does
	// not match what was declared. The more specific sentinels below say which field.
	ErrApplicationMismatch = errors.New("tenancy: application does not match its declaration")
	// ErrApplicationIDMismatch is returned by Verify when the ids differ.
	ErrApplicationIDMismatch = errors.New("tenancy: application id differs")
	// ErrApplicationCodeMismatch is returned by Verify when the codes differ.
	ErrApplicationCodeMismatch = errors.New("tenancy: application code differs")
	// ErrApplicationPoolMismatch is returned by Verify when the pools differ.
	ErrApplicationPoolMismatch = errors.New("tenancy: application pool differs")
	// ErrApplicationRefIncomplete is returned by Verify for a declaration that
	// leaves out a required field, which would pass by comparing nothing.
	ErrApplicationRefIncomplete = errors.New("tenancy: application declaration needs an id, a code and a pool")
	// ErrHostNotFound is returned when no host row matches (or the pool on the
	// context does not own it).
	ErrHostNotFound = errors.New("tenancy: host not found")
	// ErrHostTaken is returned when another application already uses the host.
	// Hosts are unique across every pool.
	ErrHostTaken = errors.New("tenancy: host already in use")
	// ErrInvalidHost is returned for a host that is not a bare host name.
	ErrInvalidHost = errors.New("tenancy: host must be a bare host name")
	// ErrApplicationCodeTaken is returned when a live application already
	// uses the code.
	ErrApplicationCodeTaken = errors.New("tenancy: application code already in use")
	// ErrApplicationProtected is returned when deleting a root application.
	ErrApplicationProtected = errors.New("tenancy: root application cannot be deleted")
	// ErrRepointNotAllowed is returned by RepointApplication in multi-pool mode:
	// moving an application to another pool would bring its audience, and every
	// credential minted for it, to a different set of users. Create a new
	// application and migrate the users instead.
	ErrRepointNotAllowed = errors.New("tenancy: an application cannot change pools in multi-pool mode")
	// ErrNotSupported is returned when the repository does not implement an optional capability
	// (listing memberships, renaming a pool, editing an application).
	ErrNotSupported = errors.New("tenancy: the repository does not support this operation")
	// ErrMembershipNotFound is returned when the user has no membership.
	ErrMembershipNotFound = errors.New("tenancy: membership not found")
	// ErrUserNotFound is returned when the user is not in the pool the call acts
	// in, so a membership cannot name it.
	ErrUserNotFound = errors.New("tenancy: user not found in the pool")
	// ErrInvalidCode is returned for a code that is not lower-case
	// letters, digits and hyphens.
	ErrInvalidCode = errors.New("tenancy: code must be 1-63 chars of a-z, 0-9 and '-'")
	// ErrInvalidName is returned for a blank name.
	ErrInvalidName = errors.New("tenancy: name is required")
	// ErrApprovalNotFound is returned when no pending approval matches.
	ErrApprovalNotFound = errors.New("tenancy: approval not found")
	// ErrAlreadyVoted is returned when an administrator votes twice on one
	// approval.
	ErrAlreadyVoted = errors.New("tenancy: this administrator already voted")
	// ErrApprovalNotAllowed is returned when the requester tries to approve
	// their own widening, or the approval is no longer pending.
	ErrApprovalNotAllowed = errors.New("tenancy: approval cannot be decided")
)
