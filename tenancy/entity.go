package tenancy

import "time"

const (
	// DefaultPoolID is the pool every pre-existing user belongs to and the
	// column default for new users.
	DefaultPoolID = "00000000-0000-7000-8000-000000000001"
	// DefaultApplicationID is the application every pre-existing role and
	// permission belongs to and the column default for new ones.
	DefaultApplicationID = "00000000-0000-7000-8000-000000000002"
	// DefaultCode is the code of the default pool and the default application.
	DefaultCode = "default"

	// ScopeApplication limits the credential to the application that issued it.
	ScopeApplication Scope = "application"
	// ScopePool lets every application of the pool accept the credential, when
	// the pool allows sharing and the application is not isolated.
	ScopePool Scope = "pool"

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

// MembershipStatus is the state of an application membership.
type MembershipStatus string

// Pool is a set of users that share credentials and an email namespace.
type Pool struct {
	CreatedAt time.Time
	ID        string
	Code      string
	Name      string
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
	// IsSystem marks the platform's own administration application, which
	// cannot be deleted.
	IsSystem bool
	// Isolated only closes: an isolated application issues and accepts only
	// application-scoped credentials, whatever the pool says.
	Isolated bool
}

// Membership records that a user may use an application.
type Membership struct {
	GrantedAt time.Time
	UserID    string
	AppID     string
	Status    MembershipStatus
	GrantedBy string
}

// Page is a keyset-paginated request: ids after After, at most Limit rows.
type Page struct {
	// After is the last id of the previous page; empty starts from the
	// beginning.
	After string
	// Limit is the maximum number of rows. The service clamps it.
	Limit int
}
