package org

import (
	"time"

	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// DefaultPoolID is the pool every pre-existing user belongs to and the
	// column default for new users. It is the same id scope uses when a call
	// carries none.
	DefaultPoolID = scope.DefaultPoolID
	// DefaultApplicationID is the application every pre-existing role and
	// permission belongs to and the column default for new ones. It is the same
	// id scope uses when a call carries none.
	DefaultApplicationID = scope.DefaultApplicationID
	// DefaultCode is the code of the default pool and the default application.
	DefaultCode = "default"
	// DefaultTenantID is the tenant that adopts every pool that existed before the tenants
	// (ADR 0009): the historical default pool and the pools of the customer.
	DefaultTenantID = "00000000-0000-7000-8000-000000000003"
	// RootTenantID is the seeded tenant of the operators. It cannot be deleted and is exempt
	// from quotas.
	RootTenantID = "00000000-0000-7000-8000-000000000004"

	// DefaultMaxPools is the pool ceiling a tenant created without one gets. It is the column
	// default of migration 048.
	DefaultMaxPools = 100
	// DefaultMaxApplications is the application ceiling a tenant created without one gets. It is
	// the column default of migration 048.
	DefaultMaxApplications = 1000

	// ScopeApplication limits the credential to the application that issued it.
	ScopeApplication Scope = "application"
	// ScopePool lets every application of the pool accept the credential, when
	// the pool allows sharing and the application is not isolated.
	ScopePool Scope = "pool"

	// ApprovalSessionScope widens the pool's session scope.
	ApprovalSessionScope ApprovalOperation = "session_scope"
	// ApprovalPATScopeMax widens the pool's PAT scope ceiling.
	ApprovalPATScopeMax ApprovalOperation = "pat_scope_max"
	// ApprovalApplicationIsolated clears an application's isolated flag.
	ApprovalApplicationIsolated ApprovalOperation = "application_isolated"

	// DefaultApprovalTTL is how long a pending widening waits for its approvers.
	DefaultApprovalTTL = 24 * time.Hour

	// ApprovalPending waits for votes.
	ApprovalPending ApprovalStatus = "pending"
	// ApprovalApproved reached its required votes and was applied.
	ApprovalApproved ApprovalStatus = "approved"
	// ApprovalRejected was rejected by an approver.
	ApprovalRejected ApprovalStatus = "rejected"
	// ApprovalExpired passed its expiry without enough votes.
	ApprovalExpired ApprovalStatus = "expired"

	// VoteApprove is the decision that approves the request.
	VoteApprove ApprovalDecision = "approve"
	// VoteReject is the decision that rejects it.
	VoteReject ApprovalDecision = "reject"

	// MembershipActive lets the member use the application.
	MembershipActive MembershipStatus = "active"
	// MembershipSuspended keeps the membership but denies entry.
	MembershipSuspended MembershipStatus = "suspended"
)

// Scope is the reach of a session or a personal access token inside a pool.
type Scope string

// PoolSettings are the pool-level credential policies (ADR 0008).
type PoolSettings struct {
	SessionScope Scope
	PATScopeMax  Scope
	// AllowShared is the platform ceiling: a pool cannot open sharing while it
	// is false, whatever SessionScope or PATScopeMax say.
	AllowShared bool
}

// ApplicationPolicy is the per-application half: an isolated application closes
// the pool's sharing for itself and never opens it.
type ApplicationPolicy struct {
	Isolated bool
}

// ApprovalOperation is the pool-setting change an approval authorizes.
type ApprovalOperation string

// ApprovalStatus is the state of a pending approval.
type ApprovalStatus string

// ApprovalDecision is the decision an administrator's vote carries.
type ApprovalDecision string

// Approval is one widening request waiting for its approvers.
type Approval struct {
	CreatedAt         time.Time
	ExpiresAt         time.Time
	DecidedAt         *time.Time
	ID                string
	PoolID            string
	Operation         ApprovalOperation
	TargetID          string
	FromValue         string
	ToValue           string
	RequestedBy       string
	Status            ApprovalStatus
	RequiredApprovals int
}

// ApprovalVote is one administrator's decision on an approval.
type ApprovalVote struct {
	CreatedAt  time.Time
	ApprovalID string
	PoolID     string
	ActorID    string
	Decision   ApprovalDecision
}

// UpdatePoolSettingsResult reports whether a change was applied or is waiting
// for approvals (one per widened setting).
type UpdatePoolSettingsResult struct {
	Approvals []Approval
	Applied   bool
}

// MembershipStatus is the state of an application membership.
type MembershipStatus string

// Pool is a set of users that share credentials and an email namespace.
type Pool struct {
	CreatedAt time.Time
	// SuspendedAt is when the pool was suspended; nil for a live pool.
	SuspendedAt     *time.Time
	ID              string
	Code            string
	Name            string
	SuspendedReason string
	// TenantID is the tenant that owns the pool (ADR 0009). It never changes. A pool created
	// without one joins DefaultTenantID.
	TenantID string
}

// Application is an OIDC client. Its Code is the token audience.
type Application struct {
	CreatedAt   time.Time
	ID          string
	Code        string
	Name        string
	Description string
	PoolID      string
	// RequireMembership makes the application invite-only: a user of PoolID
	// also needs an active Membership to enter.
	RequireMembership bool
	// IsRoot marks the root (seeded, protected) administration application, which
	// cannot be deleted.
	IsRoot bool
	// Isolated only closes: an isolated application issues and accepts only
	// application-scoped credentials, whatever the pool says.
	Isolated bool
}

// ApplicationHost maps a host name to the application that serves it. PoolID is
// the application's pool, copied so the edge learns the pool from the host alone.
type ApplicationHost struct {
	CreatedAt time.Time
	Host      string
	AppID     string
	PoolID    string
}

// Membership records that a user may use an application.
type Membership struct {
	GrantedAt time.Time
	UserID    string
	AppID     string
	Status    MembershipStatus
	GrantedBy string
}

// Tenant is the customer above the pool (ADR 0009). It owns pools and applications and the people
// who administer them. AdminPoolID is where its administrators sign in and DefaultPoolID is where
// its end users go unless a call names another pool; both are empty only while the transaction
// that creates the tenant runs.
type Tenant struct {
	CreatedAt       time.Time
	ID              string
	Code            string
	Name            string
	AdminPoolID     string
	DefaultPoolID   string
	MaxPools        int
	MaxApplications int
}

// Page is a keyset-paginated request: ids after After, at most Limit rows.
type Page struct {
	// After is the last id of the previous page; empty starts from the
	// beginning.
	After string
	// Limit is the maximum number of rows. The service clamps it.
	Limit int
}

// Suspended reports whether the pool is suspended.
func (p Pool) Suspended() bool { return p.SuspendedAt != nil }
