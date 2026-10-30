package org

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

const (
	// PermissionPoolCreate lets a tenant administrator create a pool of its tenant.
	PermissionPoolCreate Permission = "pool:create"
	// PermissionPoolDelete lets a tenant administrator delete a pool of its tenant.
	PermissionPoolDelete Permission = "pool:delete"
	// PermissionApplicationCreate lets a tenant administrator create an application.
	PermissionApplicationCreate Permission = "application:create"
	// PermissionTenantUpdate lets a tenant administrator rename its tenant.
	PermissionTenantUpdate Permission = "tenant:update"

	// PermissionSystemTenantCreate lets a platform operator create a tenant.
	PermissionSystemTenantCreate Permission = "system:tenant:create"
	// PermissionSystemTenantDelete lets a platform operator delete a tenant.
	PermissionSystemTenantDelete Permission = "system:tenant:delete"
	// PermissionSystemTenantSuspend lets a platform operator suspend or resume a tenant.
	PermissionSystemTenantSuspend Permission = "system:tenant:suspend"
	// PermissionSystemTenantList lets a platform operator list every tenant.
	PermissionSystemTenantList Permission = "system:tenant:list"
	// PermissionSystemTenantQuota lets a platform operator set a tenant's ceilings.
	PermissionSystemTenantQuota Permission = "system:tenant:quota"

	// systemScope is the first segment of a platform permission, which only the root tenant's
	// administrators hold, and systemPrefix is that segment with its separator.
	systemScope  = "system"
	systemPrefix = systemScope + ":"
	// tenantPermissionSegments and systemPermissionSegments are the shapes of a resource:action
	// code and of a system:resource:action one.
	tenantPermissionSegments = 2
	systemPermissionSegments = 3
)

var (
	// ErrInvalidPermission is returned for a code that is neither resource:action nor
	// system:resource:action.
	ErrInvalidPermission = errors.New("org: a permission is resource:action or system:resource:action")
	// permissionSegmentPattern is the shape of one segment of a permission code.
	permissionSegmentPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	// tenantPermissions is the catalog a tenant administrator signs in with (ADR 0009).
	tenantPermissions = []Permission{
		PermissionPoolCreate,
		PermissionPoolDelete,
		PermissionApplicationCreate,
		PermissionTenantUpdate,
	}
	// systemPermissions is the catalog only the root tenant's administrators hold.
	systemPermissions = []Permission{
		PermissionSystemTenantCreate,
		PermissionSystemTenantDelete,
		PermissionSystemTenantSuspend,
		PermissionSystemTenantList,
		PermissionSystemTenantQuota,
	}
)

// Permission is a permission code in the resource:action form of auth/rbac.go. A system permission
// names the scope first (`system:tenant:create`); `system` names what may be done, never a tenant
// (ADR 0009).
type Permission string

// String returns the code.
func (p Permission) String() string {
	return string(p)
}

// System reports whether the permission is a platform privilege, held by the root tenant's
// administrators only.
func (p Permission) System() bool {
	return strings.HasPrefix(string(p), systemPrefix)
}

// Valid reports whether the code has the resource:action shape, or system:resource:action for a
// system permission.
func (p Permission) Valid() bool {
	return validatePermission(string(p)) == nil
}

// ParsePermission checks a permission code and returns it typed.
func ParsePermission(code string) (Permission, error) {
	if err := validatePermission(code); err != nil {
		return "", err
	}

	return Permission(code), nil
}

// IsSystemPermission reports whether code is a valid system permission.
func IsSystemPermission(code string) bool {
	p, err := ParsePermission(code)

	return err == nil && p.System()
}

// IsTenantPermission reports whether a tenant administrator may hold code: any valid permission
// that is not a system one. A consumer's own `orders:read` qualifies; `system:tenant:create` does
// not (ADR 0009).
func IsTenantPermission(code string) bool {
	p, err := ParsePermission(code)

	return err == nil && !p.System()
}

// TenantPermissionCatalog returns the permissions a tenant administrator holds.
func TenantPermissionCatalog() []Permission {
	return slices.Clone(tenantPermissions)
}

// SystemPermissionCatalog returns the permissions only the root tenant's administrators hold.
func SystemPermissionCatalog() []Permission {
	return slices.Clone(systemPermissions)
}

// validatePermission checks the shape of a permission code.
func validatePermission(code string) error {
	segments := strings.Split(code, ":")
	switch len(segments) {
	case tenantPermissionSegments:
		if segments[0] == systemScope {
			return ErrInvalidPermission
		}

		return validateSegments(segments)
	case systemPermissionSegments:
		if segments[0] != systemScope {
			return ErrInvalidPermission
		}

		return validateSegments(segments[1:])
	default:
		return ErrInvalidPermission
	}
}

// validateSegments checks every segment of a permission code.
func validateSegments(segments []string) error {
	for _, segment := range segments {
		if !permissionSegmentPattern.MatchString(segment) {
			return ErrInvalidPermission
		}
	}

	return nil
}
