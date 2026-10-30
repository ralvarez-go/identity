package org

import (
	"errors"
	"fmt"
)

var (
	// ErrPoolNotFound is returned when no live pool matches.
	ErrPoolNotFound = errors.New("org: pool not found")
	// ErrTenantNotFound is returned when no live tenant matches (ADR 0009), and by CreatePool
	// when it names a tenant that does not exist.
	ErrTenantNotFound = errors.New("org: tenant not found")
	// ErrTenantMismatch is returned by ScopePool when the context already carries a tenant that is
	// not the pool's. The tenant comes from the pool row, never from the request.
	ErrTenantMismatch = errors.New("org: the tenant on the context is not the pool's tenant")
	// ErrPoolSuspended is returned (joined with ErrNotPermitted) when a user of a suspended
	// pool tries to enter.
	ErrPoolSuspended = errors.New("org: pool is suspended")
	// ErrPlatformRoleRequired is returned when the database refuses a change to a column that
	// belongs to the platform (the suspension of a pool, its sharing ceiling) because the
	// connecting role is neither a superuser nor a role with BYPASSRLS.
	ErrPlatformRoleRequired = errors.New("org: this change needs the platform role")
	// ErrSuspensionReason is returned when a pool is suspended without a reason.
	ErrSuspensionReason = errors.New("org: a suspension needs a reason")
	// ErrPoolCodeTaken is returned when a live pool already uses the code.
	ErrPoolCodeTaken = errors.New("org: pool code already in use")
	// ErrPoolInUse is returned when deleting a pool that live users or
	// applications still reference.
	ErrPoolInUse = errors.New("org: pool still has users or applications")
	// ErrTenantCodeTaken is returned when a live tenant already uses the code.
	ErrTenantCodeTaken = errors.New("org: tenant code already in use")
	// ErrTenantInUse is returned when deleting a tenant that owns pools other than its admin and
	// default pools, or whose two pools still hold users or applications beyond its console.
	ErrTenantInUse = errors.New("org: tenant still has pools, users or applications")
	// ErrRootTenantProtected is returned when deleting or suspending the root tenant, which is
	// seeded and holds the operators (ADR 0009).
	ErrRootTenantProtected = errors.New("org: the root tenant cannot be deleted or suspended")
	// ErrTenantQuotaExceeded is returned when creating a pool or an application would pass the
	// tenant's ceiling. The root tenant is exempt.
	ErrTenantQuotaExceeded = errors.New("org: tenant quota reached")
	// ErrInvalidQuota is returned for a tenant ceiling below the two pools or the one console
	// application every tenant is born with.
	ErrInvalidQuota = errors.New("org: a tenant needs room for its two pools and its console")
	// ErrPlatformOnly is returned when a tenant-scoped call (a tenant other than the root one on
	// the context) tries a platform operation: creating, deleting or suspending a tenant, or
	// setting its ceiling (ADR 0009).
	ErrPlatformOnly = errors.New("org: this operation belongs to the platform")
	// ErrApplicationNotFound is returned when no live application matches.
	ErrApplicationNotFound = errors.New("org: application not found")
	// ErrApplicationDeleted is returned by the platform lookup when the row
	// exists but was soft-deleted.
	ErrApplicationDeleted = errors.New("org: application was deleted")
	// ErrApplicationMismatch is wrapped by Application.Verify when the row does
	// not match what was declared. The more specific sentinels below say which field.
	ErrApplicationMismatch = errors.New("org: application does not match its declaration")
	// ErrApplicationIDMismatch is returned by Verify when the ids differ.
	ErrApplicationIDMismatch = errors.New("org: application id differs")
	// ErrApplicationCodeMismatch is returned by Verify when the codes differ.
	ErrApplicationCodeMismatch = errors.New("org: application code differs")
	// ErrApplicationPoolMismatch is returned by Verify when the pools differ.
	ErrApplicationPoolMismatch = errors.New("org: application pool differs")
	// ErrApplicationRefIncomplete is returned by Verify for a declaration that
	// leaves out a required field, which would pass by comparing nothing.
	ErrApplicationRefIncomplete = errors.New("org: application declaration needs an id, a code and a pool")
	// ErrHostNotFound is returned when no host row matches (or the pool on the
	// context does not own it).
	ErrHostNotFound = errors.New("org: host not found")
	// ErrHostTaken is returned when another application already uses the host.
	// Hosts are unique across every pool.
	ErrHostTaken = errors.New("org: host already in use")
	// ErrInvalidHost is returned for a host that is not a bare host name.
	ErrInvalidHost = errors.New("org: host must be a bare host name")
	// ErrApplicationCodeTaken is returned when a live application already
	// uses the code.
	ErrApplicationCodeTaken = errors.New("org: application code already in use")
	// ErrApplicationProtected is returned when deleting a root application.
	ErrApplicationProtected = errors.New("org: root application cannot be deleted")
	// ErrRootApplicationPool is returned when a root application names a pool that is not the root
	// tenant's (migration 051): the flag is seeded with the root pool, never somewhere else.
	ErrRootApplicationPool = errors.New("org: a root application must live in a pool of the root tenant")
	// ErrRootCodeConflict is returned by EnsureRoot when the code it seeds (the root pool's or
	// the root application's) is held by a row that is not the root tenant's: it adopts only
	// what already belongs to the root tenant.
	ErrRootCodeConflict = errors.New("org: a root code is held by a row outside the root tenant")
	// ErrCrossTenantRepoint is returned by RepointApplication when the target pool belongs to
	// another tenant (migration 052): an application's tenant is its pool's, so the move would
	// carry its audience and every credential minted for it across the tenant boundary. A move
	// inside the tenant still works.
	ErrCrossTenantRepoint = errors.New("org: an application cannot move to a pool of another tenant")
	// ErrRepointNotAllowed is returned by RepointApplication in multi-pool mode:
	// moving an application to another pool would bring its audience, and every
	// credential minted for it, to a different set of users. Create a new
	// application and migrate the users instead.
	ErrRepointNotAllowed = errors.New("org: an application cannot change pools in multi-pool mode")
	// ErrNotSupported is returned when the repository does not implement an optional capability
	// (listing memberships, renaming a pool, editing an application).
	ErrNotSupported = errors.New("org: the repository does not support this operation")
	// ErrMembershipNotFound is returned when the user has no membership.
	ErrMembershipNotFound = errors.New("org: membership not found")
	// ErrUserNotFound is returned when the user is not in the pool the call acts
	// in, so a membership cannot name it.
	ErrUserNotFound = errors.New("org: user not found in the pool")
	// ErrInvalidCode is returned for a code that is not lower-case
	// letters, digits and hyphens.
	ErrInvalidCode = errors.New("org: code must be 1-63 chars of a-z, 0-9 and '-'")
	// ErrInvalidTenantCode is returned for a tenant code that is not 1-55 characters of lower-case
	// letters, digits and hyphens: the room left under 63 is what the suffixes of its derived pool
	// and application codes need. It wraps ErrInvalidCode, so a caller testing for that keeps working.
	ErrInvalidTenantCode = fmt.Errorf(
		"%w: a tenant code is 1-55 chars of a-z, 0-9 and '-', without a leading or trailing '-'", ErrInvalidCode,
	)
	// ErrInvalidName is returned for a blank name.
	ErrInvalidName = errors.New("org: name is required")
	// ErrApprovalNotFound is returned when no pending approval matches.
	ErrApprovalNotFound = errors.New("org: approval not found")
	// ErrAlreadyVoted is returned when an administrator votes twice on one
	// approval.
	ErrAlreadyVoted = errors.New("org: this administrator already voted")
	// ErrApprovalNotAllowed is returned when the requester tries to approve
	// their own widening, or the approval is no longer pending.
	ErrApprovalNotAllowed = errors.New("org: approval cannot be decided")
)
