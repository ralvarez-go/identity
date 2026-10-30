package org_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
)

func TestPermission_shape(t *testing.T) {
	t.Parallel()

	valid := []struct {
		code   string
		system bool
	}{
		{"pool:create", false},
		{"application:create", false},
		{"tenant:update", false},
		{"orders:read", false},
		{"system:tenant:create", true},
		{"system:tenant:quota", true},
	}
	for _, c := range valid {
		perm, err := org.ParsePermission(c.code)
		require.NoError(t, err, c.code)
		require.True(t, perm.Valid(), c.code)
		require.Equal(t, c.system, perm.System(), c.code)
		require.Equal(t, c.system, org.IsSystemPermission(c.code), c.code)
		require.Equal(t, !c.system, org.IsTenantPermission(c.code), c.code)
	}

	invalid := []string{
		"",
		"pool",
		"pool:",
		":create",
		"Pool:create",
		"pool:create:extra",
		"system:tenant",
		"system:tenant:create:extra",
		"other:tenant:create",
		"pool:create:",
		"pool::create",
	}
	for _, code := range invalid {
		_, err := org.ParsePermission(code)
		require.ErrorIs(t, err, org.ErrInvalidPermission, code)
		require.False(t, org.IsSystemPermission(code), code)
		require.False(t, org.IsTenantPermission(code), code)
	}
}

func TestPermissionCatalog(t *testing.T) {
	t.Parallel()

	for _, perm := range org.TenantPermissionCatalog() {
		require.True(t, perm.Valid(), perm)
		require.False(t, perm.System(), perm)
		require.True(t, org.IsTenantPermission(perm.String()), perm)
	}
	for _, perm := range org.SystemPermissionCatalog() {
		require.True(t, perm.Valid(), perm)
		require.True(t, perm.System(), perm)
		require.True(t, org.IsSystemPermission(perm.String()), perm)
		require.False(t, org.IsTenantPermission(perm.String()), perm)
	}
	// The two catalogs do not overlap and cover the codes ADR 0009 names.
	require.Equal(t, []org.Permission{
		org.PermissionPoolCreate, org.PermissionPoolDelete,
		org.PermissionApplicationCreate, org.PermissionTenantUpdate,
	}, org.TenantPermissionCatalog())
	require.Len(t, org.SystemPermissionCatalog(), 5)
}

// A copy of a catalog does not change the package's own.
func TestPermissionCatalogIsACopy(t *testing.T) {
	t.Parallel()

	catalog := org.TenantPermissionCatalog()
	catalog[0] = "mutated:thing"
	require.Equal(t, org.PermissionPoolCreate, org.TenantPermissionCatalog()[0])
}
