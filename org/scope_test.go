package org_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/org/memory"
	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	scopePool    = "00000000-0000-7000-8000-0000000000e1"
	scopeRootPl  = "00000000-0000-7000-8000-0000000000e2"
	scopeUnknown = "00000000-0000-7000-8000-0000000000ff"
)

func newScopeRig(t *testing.T) *org.Service {
	t.Helper()
	store := memory.NewStore(memory.WithRequiredPool())
	ctx := context.Background()
	_, err := store.CreatePool(ctx, org.Pool{ID: scopePool, Code: "customer", Name: "Customer"})
	require.NoError(t, err)
	_, err = store.CreatePool(
		ctx,
		org.Pool{ID: scopeRootPl, Code: "operators", Name: "Operators", TenantID: org.RootTenantID},
	)
	require.NoError(t, err)

	return org.NewService(store)
}

func TestScopePool_derivesTheTenantFromThePoolRow(t *testing.T) {
	t.Parallel()
	svc := newScopeRig(t)

	ctx, err := svc.ScopePool(context.Background(), scopePool)
	require.NoError(t, err)
	require.Equal(t, scopePool, scope.Pool(ctx))
	require.Equal(t, org.DefaultTenantID, scope.Tenant(ctx), "a pool created without a tenant is in the default one")

	ctx, err = svc.ScopePool(context.Background(), scopeRootPl)
	require.NoError(t, err)
	require.Equal(t, org.RootTenantID, scope.Tenant(ctx))
}

// A tenant is never taken from the request: one that disagrees with the pool row is refused, and
// one that agrees changes nothing.
func TestScopePool_refusesATenantThatDisagreesWithThePool(t *testing.T) {
	t.Parallel()
	svc := newScopeRig(t)

	_, err := svc.ScopePool(scope.WithTenant(context.Background(), org.RootTenantID), scopePool)
	require.ErrorIs(t, err, org.ErrTenantMismatch)

	ctx, err := svc.ScopePool(scope.WithTenant(context.Background(), org.DefaultTenantID), scopePool)
	require.NoError(t, err)
	require.Equal(t, org.DefaultTenantID, scope.Tenant(ctx))
}

func TestScopePool_anUnknownPoolIsNotFound(t *testing.T) {
	t.Parallel()
	_, err := newScopeRig(t).ScopePool(context.Background(), scopeUnknown)
	require.True(t, errors.Is(err, org.ErrPoolNotFound))
}
