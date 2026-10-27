package auth

import (
	"context"
	"time"
)

const (
	// RoleCodeAdmin is the built-in administrator role.
	RoleCodeAdmin RoleCode = "admin"
	// RoleCodeMember is the built-in member role.
	RoleCodeMember RoleCode = "member"
)

// RoleCode identifies a role by its unique code. The two built-in codes are
// seeded by migration 004; custom codes may be added via EnsureRole at
// application startup.
type RoleCode string

// RoleWriter creates, updates, and soft-deletes roles.
type RoleWriter interface {
	// CreateRole persists a new role. Returns ErrRoleCodeTaken when the code
	// is already in use by a non-deleted role.
	CreateRole(ctx context.Context, r Role) (Role, error)

	// UpdateRole applies changes to an existing role's name, code, or description.
	UpdateRole(ctx context.Context, r Role) (Role, error)

	// DeleteRole soft-deletes the role. deletedBy records the actor for audit.
	DeleteRole(ctx context.Context, id string, deletedBy string) error
}

// RoleReader retrieves roles.
type RoleReader interface {
	// GetRoleByID retrieves a non-deleted role by primary key.
	// Returns ErrRoleNotFound when absent.
	GetRoleByID(ctx context.Context, id string) (Role, error)

	// GetRoleByCode retrieves a non-deleted role by its unique code.
	// Returns ErrRoleNotFound when absent.
	GetRoleByCode(ctx context.Context, code string) (Role, error)

	// ListRoles returns all non-deleted roles.
	ListRoles(ctx context.Context) ([]Role, error)
}

// RoleStore manages Role entities. Roles are soft-deleted so audit trails
// and foreign key references remain intact.
type RoleStore interface {
	RoleWriter
	RoleReader
}

// UserRoleStore manages role membership for users.
type UserRoleStore interface {
	// AssignRoleToUser grants roleID to userID. grantedBy records the actor.
	// No-ops when the assignment already exists.
	AssignRoleToUser(ctx context.Context, userID, roleID string, grantedBy string) error

	// RemoveRoleFromUser revokes roleID from userID.
	RemoveRoleFromUser(ctx context.Context, userID, roleID string) error

	// ListRolesForUser returns all roles currently assigned to userID.
	ListRolesForUser(ctx context.Context, userID string) ([]Role, error)
}

// PermissionWriter creates permissions and manages role grants.
type PermissionWriter interface {
	// CreatePermission persists a new permission. Returns ErrPermissionCodeTaken
	// when the code is already in use.
	CreatePermission(ctx context.Context, p Permission) (Permission, error)

	// SetRolePermission grants permID to roleID. No-ops if already granted.
	SetRolePermission(ctx context.Context, roleID, permID string) error

	// RemoveRolePermission revokes permID from roleID.
	RemoveRolePermission(ctx context.Context, roleID, permID string) error
}

// PermissionReader retrieves permissions and their role grants.
type PermissionReader interface { //nolint:interfacebloat // the four permission lookups are one read capability; splitting it would break the public API
	// GetPermissionByID retrieves a permission by primary key.
	// Returns ErrPermissionNotFound when absent.
	GetPermissionByID(ctx context.Context, id string) (Permission, error)

	// GetPermissionByCode retrieves a permission by its unique code.
	// Returns ErrPermissionNotFound when absent.
	GetPermissionByCode(ctx context.Context, code string) (Permission, error)

	// ListPermissions returns all permissions defined in the system.
	ListPermissions(ctx context.Context) ([]Permission, error)

	// ListPermissionsForRole returns the permissions granted to roleID.
	ListPermissionsForRole(ctx context.Context, roleID string) ([]Permission, error)
}

// UserPermissionResolver resolves the effective permission set for a user.
type UserPermissionResolver interface {
	// GetPermissionsForUser resolves the full permission set for a user by
	// joining role memberships → permissions. Returns codes (e.g. "orders:read").
	GetPermissionsForUser(ctx context.Context, userID string) ([]string, error)
}

// PermissionStore manages Permission entities and their assignment to roles.
// Permissions are seed data: defined at deploy time and granted to roles. They
// are created idempotently through CreatePermission (e.g. from a consuming app's
// EnsurePermissions bootstrap) rather than via an interactive management UI.
type PermissionStore interface {
	PermissionWriter
	PermissionReader
	UserPermissionResolver
}

// PermCachePort caches a user's resolved permission set on the hot path.
// The cache is invalidated whenever a role or permission assignment changes
// for the affected user. Backed by Valkey/Redis.
type PermCachePort interface {
	// Set stores the permission set for userID with the given TTL.
	Set(ctx context.Context, userID string, perms []string, ttl time.Duration) error

	// Get retrieves the cached permission set for userID.
	// Returns ok=false (and no error) on a cache miss.
	Get(ctx context.Context, userID string) (perms []string, ok bool, err error)

	// Invalidate removes the cached permission set for userID, forcing the
	// next call to GetPermissionsForUser to hit the database.
	Invalidate(ctx context.Context, userID string) error
}
