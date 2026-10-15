package tenancy

import "context"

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
	// ErrApplicationProtected for a system application.
	DeleteApplication(ctx context.Context, id, deletedBy string) error
}

// ApplicationConfigurer changes how an existing application admits users.
type ApplicationConfigurer interface {
	// SetRequireMembership switches an application between open and
	// invite-only.
	SetRequireMembership(ctx context.Context, id string, require bool) error
	// RepointApplication moves an application to another pool and, in the
	// same transaction, drops its memberships: the old pool's users do not
	// carry over.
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

// Repository is the full tenancy persistence port. The Postgres adapter in
// tenancy/postgres implements it.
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
