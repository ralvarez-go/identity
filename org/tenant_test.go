package org_test

import (
	"context"
	"strings"
	"testing"
	"uuid"

	"github.com/stretchr/testify/require"

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

// poolCapture records the pool CreatePool builds.
type poolCapture struct {
	org.Repository

	created org.Pool
}

// tenantRepo is a repository that also implements org.TenantReader.
type tenantRepo struct {
	org.Repository

	tenants []org.Tenant
}

func (r *poolCapture) CreatePool(_ context.Context, p org.Pool) (org.Pool, error) {
	r.created = p

	return p, nil
}

func (r *tenantRepo) GetTenant(_ context.Context, id string) (org.Tenant, error) {
	for _, tenant := range r.tenants {
		if tenant.ID == id {
			return tenant, nil
		}
	}

	return org.Tenant{}, org.ErrTenantNotFound
}

func (r *tenantRepo) GetTenantByCode(_ context.Context, code string) (org.Tenant, error) {
	for _, tenant := range r.tenants {
		if tenant.Code == code {
			return tenant, nil
		}
	}

	return org.Tenant{}, org.ErrTenantNotFound
}

func (r *tenantRepo) ListPoolsByTenant(_ context.Context, tenantID string, _ org.Page) ([]org.Pool, error) {
	var out []org.Pool
	for _, tenant := range r.tenants {
		if tenant.ID == tenantID {
			out = append(out, org.Pool{ID: tenant.AdminPoolID, TenantID: tenantID})
		}
	}

	return out, nil
}

func (r *tenantRepo) ListTenants(_ context.Context, page org.Page) ([]org.Tenant, error) {
	var out []org.Tenant
	for _, tenant := range r.tenants {
		if page.After != "" && tenant.ID <= page.After {
			continue
		}
		if len(out) == page.Limit {
			break
		}
		out = append(out, tenant)
	}

	return out, nil
}

func newTenantRepo() *tenantRepo {
	return &tenantRepo{tenants: []org.Tenant{
		{ID: "00000000-0000-7000-8000-000000000003", Code: "default", Name: "Default"},
		{ID: "00000000-0000-7000-8000-000000000004", Code: "root", Name: "Root"},
	}}
}

func TestTenantReads(t *testing.T) {
	t.Parallel()

	svc := org.NewService(newTenantRepo())

	tenant, err := svc.GetTenant(t.Context(), org.RootTenantID)
	require.NoError(t, err)
	require.Equal(t, "root", tenant.Code)

	byCode, err := svc.GetTenantByCode(t.Context(), "default")
	require.NoError(t, err)
	require.Equal(t, org.DefaultTenantID, byCode.ID)

	_, err = svc.GetTenant(t.Context(), uuid.New().String())
	require.ErrorIs(t, err, org.ErrTenantNotFound)

	page, next, err := svc.ListTenants(t.Context(), org.Page{Limit: 1})
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, org.DefaultTenantID, page[0].ID)
	require.Equal(t, org.DefaultTenantID, next)

	page, next, err = svc.ListTenants(t.Context(), org.Page{After: next, Limit: 10})
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, org.RootTenantID, page[0].ID)
	require.Empty(t, next)
}

func TestTenantReadsWithoutTheCapability(t *testing.T) {
	t.Parallel()

	svc := org.NewService(&fakeRepo{})
	_, err := svc.GetTenant(t.Context(), org.DefaultTenantID)
	require.ErrorIs(t, err, org.ErrNotSupported)
	_, _, err = svc.ListTenants(t.Context(), org.Page{})
	require.ErrorIs(t, err, org.ErrNotSupported)
}

func TestValidateTenantCode(t *testing.T) {
	t.Parallel()

	require.NoError(t, org.ValidateTenantCode("acme"))
	require.NoError(t, org.ValidateTenantCode(strings.Repeat("a", 55)))
	require.ErrorIs(t, org.ValidateTenantCode(strings.Repeat("a", 56)), org.ErrInvalidCode)
	require.ErrorIs(t, org.ValidateTenantCode("Acme"), org.ErrInvalidCode)
	require.ErrorIs(t, org.ValidateTenantCode(""), org.ErrInvalidCode)
}

// A tenant code has its own message (1-55, not the 1-63 of a pool code) and still matches
// ErrInvalidCode, so a caller that tests for the general sentinel keeps working.
func TestValidateTenantCode_hasItsOwnSentinel(t *testing.T) {
	t.Parallel()

	for _, code := range []string{strings.Repeat("a", 56), "Acme", "", "-acme", "acme-"} {
		err := org.ValidateTenantCode(code)
		require.ErrorIs(t, err, org.ErrInvalidTenantCode, "code %q", code)
		require.ErrorIs(t, err, org.ErrInvalidCode, "code %q", code)
	}
	require.Contains(t, org.ErrInvalidTenantCode.Error(), "1-55")
}

// CreatePool takes the tenant from the context, so a tenant administrator cannot name one.
func TestCreatePoolUsesTheTenantOnTheContext(t *testing.T) {
	t.Parallel()

	repo := &poolCapture{Repository: &fakeRepo{}}
	svc := org.NewService(repo)

	ctx := scope.WithTenant(t.Context(), org.RootTenantID)
	_, err := svc.CreatePool(ctx, "captured", "Captured")
	require.NoError(t, err)
	require.Equal(t, org.RootTenantID, repo.created.TenantID)

	_, err = svc.CreatePool(t.Context(), "untenanted", "Untenanted")
	require.NoError(t, err)
	require.Empty(t, repo.created.TenantID)
}
