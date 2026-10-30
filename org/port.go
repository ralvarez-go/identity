package org

import (
	"context"
	"time"
)

// PoolReader is the query half of the pool persistence port.
type PoolReader interface {
	// GetPool returns the live pool, or ErrPoolNotFound.
	GetPool(ctx context.Context, id string) (Pool, error)
	// GetPoolByCode returns the live pool with the code, or ErrPoolNotFound.
	GetPoolByCode(ctx context.Context, code string) (Pool, error)
	// ListPools returns one keyset page of live pools ordered by id.
	ListPools(ctx context.Context, page Page) ([]Pool, error)
}

// PoolWriter is the mutating half of the pool persistence port.
type PoolWriter interface {
	// CreatePool stores a pool, or returns ErrPoolCodeTaken.
	CreatePool(ctx context.Context, pool Pool) (Pool, error)
	// DeletePool soft-deletes a pool nothing references, or returns
	// ErrPoolInUse / ErrPoolNotFound.
	DeletePool(ctx context.Context, id, deletedBy string) error
}

// ApplicationReader is the query half of the application persistence port.
type ApplicationReader interface {
	// GetApplication returns the live application, or ErrApplicationNotFound.
	GetApplication(ctx context.Context, id string) (Application, error)
	// GetApplicationByCode returns the live application with the code, or
	// ErrApplicationNotFound.
	GetApplicationByCode(ctx context.Context, code string) (Application, error)
	// ListApplications returns one keyset page ordered by id.
	ListApplications(ctx context.Context, page Page) ([]Application, error)
}

// ApplicationWriter creates and removes applications.
type ApplicationWriter interface {
	// CreateApplication stores an application, or returns
	// ErrApplicationCodeTaken / ErrPoolNotFound.
	CreateApplication(ctx context.Context, app Application) (Application, error)
	// DeleteApplication soft-deletes an application, or returns
	// ErrApplicationProtected for a root application.
	DeleteApplication(ctx context.Context, id, deletedBy string) error
}

// ApplicationConfigurer changes how an existing application admits users.
type ApplicationConfigurer interface {
	// SetRequireMembership switches an application between open and
	// invite-only.
	SetRequireMembership(ctx context.Context, id string, require bool) error
	// RepointApplication moves an application to another pool and, in the
	// same transaction, drops its memberships: the old pool's users do not
	// carry over. A target pool of another tenant is ErrCrossTenantRepoint.
	RepointApplication(ctx context.Context, id, poolID string) error
}

// MembershipReader is the query half of the membership persistence port.
type MembershipReader interface {
	// GetMembership returns the membership, or ErrMembershipNotFound.
	GetMembership(ctx context.Context, userID, appID string) (Membership, error)
}

// MembershipWriter is the mutating half of the membership persistence port.
type MembershipWriter interface {
	// Grant makes the user an active member, re-activating a suspended one.
	Grant(ctx context.Context, userID, appID, grantedBy string) (Membership, error)
	// SetStatus suspends or re-activates a membership, or returns
	// ErrMembershipNotFound.
	SetStatus(ctx context.Context, userID, appID string, status MembershipStatus) error
	// Revoke removes the membership, or returns ErrMembershipNotFound.
	Revoke(ctx context.Context, userID, appID string) error
}

// SettingsStore is the optional capability of a repository that persists the
// pool settings and can read the per-application policy (ADR 0008).
type SettingsStore interface { //nolint:interfacebloat // the pool settings are one capability
	// GetPoolSettings returns the pool's credential policies.
	GetPoolSettings(ctx context.Context, poolID string) (PoolSettings, error)
	// GetApplicationPolicy returns the application's policy, scoped to poolID.
	GetApplicationPolicy(ctx context.Context, appID, poolID string) (ApplicationPolicy, error)
	// UpdatePoolSettings writes the pool's credential policies.
	UpdatePoolSettings(ctx context.Context, poolID string, settings PoolSettings) error
	// UpdateApplicationPolicy writes an application's isolated flag.
	UpdateApplicationPolicy(ctx context.Context, appID, poolID string, isolated bool) error
}

// ApprovalStore is the optional capability of a repository that persists the
// widening approvals of ADR 0008.
type ApprovalStore interface { //nolint:interfacebloat // the approval lifecycle is one capability
	// CreateApproval stores a pending request and returns it.
	CreateApproval(ctx context.Context, approval Approval) (Approval, error)
	// GetApproval returns one request of the pool, or ErrApprovalNotFound.
	GetApproval(ctx context.Context, id, poolID string) (Approval, error)
	// ListApprovals returns the pool's requests with that status, newest first.
	ListApprovals(ctx context.Context, poolID string, status ApprovalStatus) ([]Approval, error)
	// AddVote records a vote once per administrator and returns the number of
	// approve votes.
	AddVote(ctx context.Context, vote ApprovalVote) (int, error)
	// DecideApproval closes a request with status and the decision time.
	DecideApproval(ctx context.Context, id, poolID string, status ApprovalStatus, at time.Time) error
}

// ApprovalApplier is the OPTIONAL atomic extension of ApprovalStore: one call
// records the vote, applies the change when the approve votes reach the
// request's snapshot, and closes the request, so two concurrent approvers can
// never apply the same widening twice and a failure leaves nothing half done.
// The in-memory and Postgres repositories implement it; Service.ApproveSetting
// uses it when present and keeps the sequential path otherwise.
type ApprovalApplier interface {
	// ApplyApproval records vote (approve or reject), applies the change once
	// the approve count reaches the request's RequiredApprovals, and closes the
	// request. It returns the request after the call and whether it applied the
	// change. It reports ErrApprovalNotAllowed for a request that is no longer
	// pending, is expired, or whose requester is the voter, and ErrAlreadyVoted
	// for a second vote by the same administrator.
	ApplyApproval(ctx context.Context, vote ApprovalVote, at time.Time) (Approval, bool, error)
}

// CredentialRevoker is the optional port that cuts credentials when a policy
// narrows or a membership leaves the application. The library calls it; the
// consumer wires it over its auth and PAT stores (L0-8).
type CredentialRevoker interface {
	// RevokeShared revokes the pool's shared credentials after the pool closed
	// sharing or an application became isolated.
	RevokeShared(ctx context.Context, poolID string) error
	// RevokeUserApplication revokes userID's credentials for appID after the
	// membership was suspended or removed.
	RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error
}

// TenantReader is the query half of the tenant persistence port (ADR 0009). The reads cross pools,
// so they run on the platform role; on the application role the row-level-security policy scopes
// them to the tenant on the context.
type TenantReader interface {
	// GetTenant returns the live tenant, or ErrTenantNotFound.
	GetTenant(ctx context.Context, id string) (Tenant, error)
	// GetTenantByCode returns the live tenant with the code, or ErrTenantNotFound.
	GetTenantByCode(ctx context.Context, code string) (Tenant, error)
	// ListTenants returns one keyset page of live tenants ordered by id.
	ListTenants(ctx context.Context, page Page) ([]Tenant, error)
}

// TenantPoolReader is the optional capability of a repository that lists the pools of one tenant,
// for a tenant-wide suspension.
type TenantPoolReader interface {
	// ListPoolsByTenant returns one keyset page of a tenant's live pools ordered by id.
	ListPoolsByTenant(ctx context.Context, tenantID string, page Page) ([]Pool, error)
}

// TenantWriter is the mutating half of the tenant persistence port (ADR 0009). Creating, deleting
// and re-ceilinging a tenant are platform work; renaming is the platform's or the tenant's own
// (TenantRenamer), never a connection of the tenant's.
type TenantWriter interface {
	// CreateTenant stores the tenant, its admin pool, its default pool and the console
	// application of the admin pool in one transaction, and names both pools on the row. It
	// returns ErrTenantCodeTaken, ErrPoolCodeTaken, ErrApplicationCodeTaken or ErrInvalidCode.
	CreateTenant(ctx context.Context, tenant Tenant) (Tenant, error)
	// DeleteTenant soft-deletes a tenant, its console application and both pools, or returns
	// ErrTenantNotFound, ErrRootTenantProtected or ErrTenantInUse.
	DeleteTenant(ctx context.Context, id, deletedBy string) error
	// SetTenantQuotas writes the tenant's ceilings. Only the platform calls it.
	SetTenantQuotas(ctx context.Context, id string, maxPools, maxApplications int) error
}

// TenantRenamer is the optional capability of a repository that renames a tenant. The name is the
// one column of the row a tenant-scoped connection may change (migration 049); the service decides
// whether the caller may.
type TenantRenamer interface {
	// RenameTenant changes a live tenant's name, or returns ErrTenantNotFound.
	RenameTenant(ctx context.Context, id, name string) error
}

// TenantPoolNamer is the optional capability of a repository that names the pools of a tenant that
// has none yet. EnsureRoot needs it: the root tenant is seeded without pools (migration 048) and
// gets them afterwards, while CreateTenant names the pools in its own transaction.
type TenantPoolNamer interface {
	// NameTenantPools sets the admin and default pool of a live tenant that has none yet, and
	// changes nothing when it already has them. Both pools must belong to the tenant. It returns
	// ErrTenantNotFound or ErrPoolNotFound.
	NameTenantPools(ctx context.Context, id, adminPoolID, defaultPoolID string) error
}

// TenantPoolSuspender is the optional capability of a repository that suspends every live pool of
// a tenant in one store call, so a tenant suspension is all or nothing instead of one transaction
// per pool. A repository without it still works through the per-pool path.
type TenantPoolSuspender interface {
	// SuspendPoolsByTenant suspends every live pool of the tenant and returns their ids.
	SuspendPoolsByTenant(ctx context.Context, tenantID, reason string) ([]string, error)
}

// TenantPoolResumer is the optional capability of a repository that resumes every pool of a tenant
// in one store call, the counterpart of TenantPoolSuspender.
type TenantPoolResumer interface {
	// ResumePoolsByTenant clears the suspension of every live pool of the tenant and returns their
	// ids.
	ResumePoolsByTenant(ctx context.Context, tenantID string) ([]string, error)
}

// Repository is the full org persistence port. The Postgres adapter in
// org/postgres implements it.
//
//nolint:interfacebloat // a pure aggregation of the persistence ports a single adapter implements
type Repository interface {
	PoolReader
	PoolWriter
	ApplicationReader
	ApplicationWriter
	ApplicationConfigurer
	MembershipReader
	MembershipWriter
}

// MembershipLister is an optional capability of a repository: reading an application's
// memberships in bulk. Service.ListMemberships and CountMemberships report ErrNotSupported over a
// repository that does not implement it, so existing repositories keep working.
type MembershipLister interface {
	// ListMemberships returns one keyset page of the application's memberships ordered by user
	// id; page.After is the last user id of the previous page.
	ListMemberships(ctx context.Context, appID string, page Page) ([]Membership, error)
	// CountMemberships counts the application's memberships.
	CountMemberships(ctx context.Context, appID string) (int, error)
}

// PoolRenamer is an optional capability of a repository: changing a pool's name. The code, which
// users sign in under and applications point at, never changes.
type PoolRenamer interface {
	// RenamePool sets the live pool's name, or returns ErrPoolNotFound.
	RenamePool(ctx context.Context, id, name string) error
}

// ApplicationEditor is an optional capability of a repository: changing an application's name and
// description. The code, which is the token audience, never changes.
type ApplicationEditor interface {
	// UpdateApplication sets the live application's name and description, or returns
	// ErrApplicationNotFound.
	UpdateApplication(ctx context.Context, id, name, description string) error
}

// ApplicationPlatformReader is an optional capability of a repository: reading an application by
// id with no pool on the context. It is for the platform role (a deploy-time check, a job), which
// bypasses row-level security; the pool-scoped GetApplication cannot answer which pool an
// application belongs to before the caller has one. Service.GetApplicationPlatform reports
// ErrNotSupported over a repository that does not implement it.
type ApplicationPlatformReader interface {
	// GetApplicationPlatform returns the application with the id whatever its pool, or
	// ErrApplicationNotFound when no row has it, or ErrApplicationDeleted when the row was
	// soft-deleted.
	GetApplicationPlatform(ctx context.Context, id string) (Application, error)
}

// HostWriter registers and removes the hosts of the pool on the context.
type HostWriter interface {
	// AddHost registers host (already normalized) for the live application appID of
	// the pool on the context. It returns ErrApplicationNotFound when the pool does
	// not own the application and ErrHostTaken when any pool already uses the host.
	AddHost(ctx context.Context, appID, host string) (ApplicationHost, error)
	// RemoveHost removes a host of the pool on the context, or returns ErrHostNotFound.
	RemoveHost(ctx context.Context, host string) error
}

// HostReader reads hosts. Resolving and listing across pools take no pool on the
// context: the edge resolves a host before it has one.
type HostReader interface {
	// ListApplicationHosts returns the hosts of an application of the pool on the context.
	ListApplicationHosts(ctx context.Context, appID string) ([]ApplicationHost, error)
	// ResolveHost returns the row of a host whatever its pool, or ErrHostNotFound.
	ResolveHost(ctx context.Context, host string) (ApplicationHost, error)
	// ListHosts returns one keyset page of every host ordered by host; page.After is
	// the last host of the previous page.
	ListHosts(ctx context.Context, page Page) ([]ApplicationHost, error)
}

// HostStore is an optional capability of a repository: the host → application map
// kept in the database. The Service reports ErrNotSupported over a repository that
// does not implement it.
type HostStore interface {
	HostWriter
	HostReader
}

// PoolSuspender is an optional capability of a repository: suspending and resuming a pool.
// The Service reports ErrNotSupported over a repository that does not implement it, and
// CanEnter then skips the suspension check.
type PoolSuspender interface {
	// SuspendPool marks the live pool suspended with reason, or returns ErrPoolNotFound.
	// Suspending again replaces the reason and keeps the first time.
	SuspendPool(ctx context.Context, id, reason string) error
	// ResumePool clears the suspension; resuming a live pool is not an error. An unknown
	// pool is ErrPoolNotFound.
	ResumePool(ctx context.Context, id string) error
}

// PoolRevoker is the optional bulk capability of a CredentialRevoker: cutting every
// credential a pool holds, shared or not, when the pool is suspended.
type PoolRevoker interface {
	// RevokePool revokes every credential of poolID.
	RevokePool(ctx context.Context, poolID string) error
}

// Auditor receives the pool lifecycle events (pool.suspend, pool.resume). It is best-effort:
// nothing it does can fail a call. Adapt it to the audit store of the deployment.
type Auditor interface {
	AuditPool(ctx context.Context, action, poolID string, detail map[string]any)
}
