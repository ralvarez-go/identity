package postgres

import (
	"context"
	"fmt"
	"uuid"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/org"
	tdb "go.ralva.dev/identity/v3/org/postgres/db"
)

// nilUUID stands in for an unset pool id in a query that compares uuids: no row has it.
const nilUUID = "00000000-0000-0000-0000-000000000000"

var (
	_ org.TenantReader     = (*Store)(nil)
	_ org.TenantPoolReader = (*Store)(nil)
	_ org.TenantWriter     = (*Store)(nil)
	_ org.TenantPoolNamer  = (*Store)(nil)
)

// GetTenant implements org.TenantReader.
func (s *Store) GetTenant(ctx context.Context, id string) (org.Tenant, error) {
	row, err := s.q.GetTenant(ctx, id)
	if err != nil {
		return org.Tenant{}, mapMissing(err, org.ErrTenantNotFound, "postgres: get tenant")
	}

	return toTenant(tenantRow{
		ID: row.ID, Code: row.Code, Name: row.Name,
		AdminPoolID: row.AdminPoolID, DefaultPoolID: row.DefaultPoolID,
		MaxPools: row.MaxPools, MaxApplications: row.MaxApplications, CreatedAt: row.CreatedAt,
	}), nil
}

// GetTenantByCode implements org.TenantReader.
func (s *Store) GetTenantByCode(ctx context.Context, code string) (org.Tenant, error) {
	row, err := s.q.GetTenantByCode(ctx, code)
	if err != nil {
		return org.Tenant{}, mapMissing(err, org.ErrTenantNotFound, "postgres: get tenant by code")
	}

	return toTenant(tenantRow{
		ID: row.ID, Code: row.Code, Name: row.Name,
		AdminPoolID: row.AdminPoolID, DefaultPoolID: row.DefaultPoolID,
		MaxPools: row.MaxPools, MaxApplications: row.MaxApplications, CreatedAt: row.CreatedAt,
	}), nil
}

// ListTenants implements org.TenantReader: one keyset page ordered by id.
func (s *Store) ListTenants(ctx context.Context, page org.Page) ([]org.Tenant, error) {
	rows, err := s.q.ListTenants(
		ctx,
		tdb.ListTenantsParams{AfterID: page.After, PageLimit: pageLimit(page.Limit)},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list tenants: %w", err)
	}

	tenants := make([]org.Tenant, 0, len(rows))
	for _, row := range rows {
		tenants = append(tenants, toTenant(tenantRow{
			ID: row.ID, Code: row.Code, Name: row.Name,
			AdminPoolID: row.AdminPoolID, DefaultPoolID: row.DefaultPoolID,
			MaxPools: row.MaxPools, MaxApplications: row.MaxApplications, CreatedAt: row.CreatedAt,
		}))
	}

	return tenants, nil
}

// ListPoolsByTenant implements org.TenantReader: one keyset page of a tenant's live pools.
func (s *Store) ListPoolsByTenant(
	ctx context.Context, tenantID string, page org.Page,
) ([]org.Pool, error) {
	rows, err := s.q.ListPoolsByTenant(ctx, tdb.ListPoolsByTenantParams{
		TenantID: tenantID, AfterID: page.After, PageLimit: pageLimit(page.Limit),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list pools by tenant: %w", err)
	}

	pools := make([]org.Pool, 0, len(rows))
	for _, row := range rows {
		pools = append(pools, toPool(
			row.ID, row.Code, row.Name, row.TenantID, row.CreatedAt, row.SuspendedAt, row.SuspendedReason,
		))
	}

	return pools, nil
}

// CreateTenant implements org.TenantWriter: the tenant, its two pools and its console application
// commit together.
func (s *Store) CreateTenant(ctx context.Context, tenant org.Tenant) (org.Tenant, error) {
	var created org.Tenant
	err := s.withinTx(ctx, func(ctx context.Context) error {
		var err error
		created, err = s.createTenant(ctx, tenant)

		return err
	})
	if err != nil {
		return org.Tenant{}, err
	}

	return created, nil
}

// createTenant inserts the tenant, its pools and its console through q.
func (s *Store) createTenant(ctx context.Context, tenant org.Tenant) (org.Tenant, error) {
	maxPools, err := checkedInt32(tenant.MaxPools, "max_pools")
	if err != nil {
		return org.Tenant{}, err
	}
	maxApps, err := checkedInt32(tenant.MaxApplications, "max_applications")
	if err != nil {
		return org.Tenant{}, err
	}
	if _, err := s.q.InsertTenant(ctx, tdb.InsertTenantParams{
		ID: tenant.ID, Code: tenant.Code, Name: tenant.Name,
		MaxPools: maxPools, MaxApplications: maxApps,
	}); err != nil {
		if postgres.IsUniqueViolation(err) {
			return org.Tenant{}, org.ErrTenantCodeTaken
		}

		return org.Tenant{}, fmt.Errorf("postgres: insert tenant: %w", err)
	}

	adminID, defaultID := uuid.NewV7().String(), uuid.NewV7().String()
	if err := s.insertTenantPool(
		ctx, adminID, org.TenantAdminPoolCode(tenant.Code), "admin", tenant,
	); err != nil {
		return org.Tenant{}, err
	}
	if err := s.insertTenantPool(
		ctx, defaultID, org.TenantDefaultPoolCode(tenant.Code), "default", tenant,
	); err != nil {
		return org.Tenant{}, err
	}
	if _, err := s.q.InsertApplication(ctx, tdb.InsertApplicationParams{
		ID:                uuid.NewV7().String(),
		Code:              org.TenantConsoleCode(tenant.Code),
		Name:              tenant.Name + " console",
		Description:       postgres.Text(""),
		PoolID:            adminID,
		RequireMembership: false,
		IsRoot:            false,
	}); err != nil {
		if postgres.IsUniqueViolation(err) {
			return org.Tenant{}, org.ErrApplicationCodeTaken
		}

		return org.Tenant{}, fmt.Errorf("postgres: insert tenant console: %w", err)
	}

	row, err := s.q.SetTenantPools(ctx, tdb.SetTenantPoolsParams{
		ID: tenant.ID, AdminPoolID: postgres.UUID(adminID), DefaultPoolID: postgres.UUID(defaultID),
	})
	if err != nil {
		return org.Tenant{}, fmt.Errorf("postgres: set tenant pools: %w", err)
	}

	return toTenant(tenantRow{
		ID: row.ID, Code: row.Code, Name: row.Name,
		AdminPoolID: row.AdminPoolID, DefaultPoolID: row.DefaultPoolID,
		MaxPools: row.MaxPools, MaxApplications: row.MaxApplications, CreatedAt: row.CreatedAt,
	}), nil
}

// insertTenantPool inserts one of the two pools a tenant is born with.
func (s *Store) insertTenantPool(ctx context.Context, id, code, label string, tenant org.Tenant) error {
	_, err := s.q.InsertPool(ctx, tdb.InsertPoolParams{
		ID: id, Code: code, Name: tenant.Name + " (" + label + ")", TenantID: tenant.ID,
	})
	if err != nil {
		if postgres.IsUniqueViolation(err) {
			return org.ErrPoolCodeTaken
		}

		return fmt.Errorf("postgres: insert tenant pool: %w", err)
	}

	return nil
}

// DeleteTenant implements org.TenantWriter: the checks and the three soft deletes commit together.
func (s *Store) DeleteTenant(ctx context.Context, id, deletedBy string) error {
	err := s.withinTx(ctx, func(ctx context.Context) error {
		return s.deleteTenant(ctx, id, deletedBy)
	})
	if err != nil {
		return err
	}

	return nil
}

// deleteTenant locks the tenant row, refuses a tenant in use and soft-deletes the console, both
// pools and the tenant.
func (s *Store) deleteTenant(ctx context.Context, id, deletedBy string) error {
	row, err := s.q.LockTenant(ctx, id)
	if err != nil {
		return mapMissing(err, org.ErrTenantNotFound, "postgres: lock tenant")
	}
	if id == org.RootTenantID {
		return org.ErrRootTenantProtected
	}
	tenant := toTenant(tenantRow{
		ID: row.ID, Code: row.Code, Name: row.Name,
		AdminPoolID: row.AdminPoolID, DefaultPoolID: row.DefaultPoolID,
		MaxPools: row.MaxPools, MaxApplications: row.MaxApplications, CreatedAt: row.CreatedAt,
	})
	deps, err := s.q.CountTenantDependents(ctx, tdb.CountTenantDependentsParams{
		TenantID:      id,
		AdminPoolID:   orNilUUID(tenant.AdminPoolID),
		DefaultPoolID: orNilUUID(tenant.DefaultPoolID),
		ConsoleCode:   org.TenantConsoleCode(tenant.Code),
	})
	if err != nil {
		return fmt.Errorf("postgres: count tenant dependents: %w", err)
	}
	if deps.OtherPools > 0 || deps.Users > 0 || deps.Applications > 0 {
		return org.ErrTenantInUse
	}

	if tenant.AdminPoolID != "" {
		if _, err = s.q.DeleteTenantConsole(ctx, tdb.DeleteTenantConsoleParams{
			PoolID:    tenant.AdminPoolID,
			Code:      org.TenantConsoleCode(tenant.Code),
			DeletedBy: pgUUID(deletedBy),
		}); err != nil {
			return platformOrWrap(err, "postgres: delete tenant console")
		}
	}
	for _, poolID := range distinctPools(tenant.AdminPoolID, tenant.DefaultPoolID) {
		n, err := s.q.DeletePool(ctx, tdb.DeletePoolParams{ID: poolID, DeletedBy: pgUUID(deletedBy)})
		if err != nil {
			return platformOrWrap(err, "postgres: delete tenant pool")
		}
		if n == 0 {
			return org.ErrPoolNotFound
		}
	}
	n, err := s.q.DeleteTenant(ctx, tdb.DeleteTenantParams{ID: id, DeletedBy: pgUUID(deletedBy)})
	if err != nil {
		return platformOrWrap(err, "postgres: delete tenant")
	}
	if n == 0 {
		return org.ErrTenantNotFound
	}

	return nil
}

// SetTenantQuotas implements org.TenantWriter. The store writes what it is given; the service and
// the permission check keep the operation to the platform, and the tenants guard (migration 049)
// refuses the write from any other role with ErrPlatformRoleRequired.
func (s *Store) SetTenantQuotas(ctx context.Context, id string, maxPools, maxApplications int) error {
	mp, err := checkedInt32(maxPools, "max_pools")
	if err != nil {
		return err
	}
	ma, err := checkedInt32(maxApplications, "max_applications")
	if err != nil {
		return err
	}
	n, err := s.q.SetTenantQuotas(ctx, tdb.SetTenantQuotasParams{
		ID: id, MaxPools: mp, MaxApplications: ma,
	})
	if err != nil {
		return platformOrWrap(err, "postgres: set tenant quotas")
	}
	if n == 0 {
		return org.ErrTenantNotFound
	}

	return nil
}

// RenameTenant implements org.TenantRenamer. The tenants guard (migration 049) leaves the name
// writable for the tenant's own row; who may call this is the service's decision.
func (s *Store) RenameTenant(ctx context.Context, id, name string) error {
	n, err := s.q.RenameTenant(ctx, tdb.RenameTenantParams{ID: id, Name: name})
	if err != nil {
		return fmt.Errorf("postgres: rename tenant: %w", err)
	}
	if n == 0 {
		return org.ErrTenantNotFound
	}

	return nil
}

// NameTenantPools implements org.TenantPoolNamer: it names the pools of a tenant that has none and
// leaves a tenant that has them alone.
func (s *Store) NameTenantPools(ctx context.Context, id, adminPoolID, defaultPoolID string) error {
	n, err := s.q.NameTenantPools(ctx, tdb.NameTenantPoolsParams{
		ID: id, AdminPoolID: postgres.UUID(adminPoolID), DefaultPoolID: postgres.UUID(defaultPoolID),
	})
	if err != nil {
		if postgres.IsForeignKeyViolation(err) {
			return org.ErrPoolNotFound
		}

		return fmt.Errorf("postgres: name tenant pools: %w", err)
	}
	if n > 0 {
		return nil
	}
	if _, err = s.GetTenant(ctx, id); err != nil {
		return err
	}

	return nil // the tenant already has its pools
}

// orNilUUID returns id, or the nil UUID when it is empty.
func orNilUUID(id string) string {
	if id == "" {
		return nilUUID
	}

	return id
}

// distinctPools returns the two ids without repeating one (the default tenant names the same pool
// twice).
func distinctPools(admin, def string) []string {
	switch {
	case admin == "":
		return []string{def}
	case def == "" || def == admin:
		return []string{admin}
	default:
		return []string{admin, def}
	}
}
