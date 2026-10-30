package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

var _ org.TenantReader = (*Store)(nil)

// GetTenant implements org.TenantReader.
func (s *Store) GetTenant(ctx context.Context, id string) (org.Tenant, error) {
	row, err := s.q.GetTenant(ctx, id)
	if err != nil {
		return org.Tenant{}, mapMissing(err, org.ErrTenantNotFound, "postgres: get tenant")
	}

	return toTenant(
		row.ID, row.Code, row.Name, row.AdminPoolID, row.DefaultPoolID,
		row.MaxPools, row.MaxApplications, row.CreatedAt,
	), nil
}

// GetTenantByCode implements org.TenantReader.
func (s *Store) GetTenantByCode(ctx context.Context, code string) (org.Tenant, error) {
	row, err := s.q.GetTenantByCode(ctx, code)
	if err != nil {
		return org.Tenant{}, mapMissing(err, org.ErrTenantNotFound, "postgres: get tenant by code")
	}

	return toTenant(
		row.ID, row.Code, row.Name, row.AdminPoolID, row.DefaultPoolID,
		row.MaxPools, row.MaxApplications, row.CreatedAt,
	), nil
}

// ListTenants implements org.TenantReader: one keyset page ordered by id.
func (s *Store) ListTenants(ctx context.Context, page org.Page) ([]org.Tenant, error) {
	rows, err := s.q.ListTenants(
		ctx,
		tdb.ListTenantsParams{AfterID: page.After, PageLimit: int32(page.Limit)},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list tenants: %w", err)
	}

	tenants := make([]org.Tenant, 0, len(rows))
	for _, row := range rows {
		tenants = append(tenants, toTenant(
			row.ID, row.Code, row.Name, row.AdminPoolID, row.DefaultPoolID,
			row.MaxPools, row.MaxApplications, row.CreatedAt,
		))
	}

	return tenants, nil
}

// toTenant maps the generated columns onto the domain model.
func toTenant(
	id, code, name string, adminPoolID, defaultPoolID pgtype.UUID,
	maxPools, maxApplications int32, created pgtype.Timestamptz,
) org.Tenant {
	return org.Tenant{
		ID: id, Code: code, Name: name,
		AdminPoolID: pgkit.UUIDString(adminPoolID), DefaultPoolID: pgkit.UUIDString(defaultPoolID),
		MaxPools: int(maxPools), MaxApplications: int(maxApplications),
		CreatedAt: timeOf(created),
	}
}
