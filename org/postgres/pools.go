package postgres

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

// CreatePool implements org.PoolStore. The tenant is resolved first (the one named, or the default
// tenant), its row is locked and the ceiling checked in the same transaction, so two concurrent
// creations cannot both pass it (ADR 0009).
func (s *Store) CreatePool(ctx context.Context, p org.Pool) (org.Pool, error) {
	tenantID := p.TenantID
	if tenantID == "" {
		tenantID = org.DefaultTenantID
	}
	var pool org.Pool
	err := s.withinTx(ctx, func(ctx context.Context) error {
		if quotaErr := s.checkPoolQuota(ctx, tenantID); quotaErr != nil {
			return quotaErr
		}
		row, err := s.q.InsertPool(ctx, tdb.InsertPoolParams{
			ID: p.ID, Code: p.Code, Name: p.Name, TenantID: tenantID,
		})
		if err != nil {
			switch {
			case pgerr.IsUniqueViolation(err):
				return org.ErrPoolCodeTaken
			case pgerr.IsForeignKeyViolation(err):
				return org.ErrTenantNotFound
			case pgerr.HasCode(err, sqlstateTenantQuota):
				return org.ErrTenantQuotaExceeded
			default:
				return fmt.Errorf("postgres: insert pool: %w", err)
			}
		}
		pool = toPool(row.ID, row.Code, row.Name, row.TenantID, row.CreatedAt, row.SuspendedAt, row.SuspendedReason)

		return nil
	})
	if err != nil {
		return org.Pool{}, err
	}

	return pool, nil
}

// checkPoolQuota locks the tenant row and refuses a pool beyond the tenant's ceiling. The root
// tenant is exempt (ADR 0009).
func (s *Store) checkPoolQuota(ctx context.Context, tenantID string) error {
	tenant, err := s.q.LockTenant(ctx, tenantID)
	if err != nil {
		return mapMissing(err, org.ErrTenantNotFound, "postgres: lock tenant")
	}
	if tenantID == org.RootTenantID {
		return nil
	}
	n, err := s.q.CountTenantPools(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("postgres: count tenant pools: %w", err)
	}
	if n >= int64(tenant.MaxPools) {
		return org.ErrTenantQuotaExceeded
	}

	return nil
}

// GetPool implements org.PoolStore.
func (s *Store) GetPool(ctx context.Context, id string) (org.Pool, error) {
	row, err := s.q.GetPool(ctx, id)
	if err != nil {
		return org.Pool{}, mapMissing(err, org.ErrPoolNotFound, "postgres: get pool")
	}

	return toPool(row.ID, row.Code, row.Name, row.TenantID, row.CreatedAt, row.SuspendedAt, row.SuspendedReason), nil
}

// GetPoolByCode implements org.PoolStore.
func (s *Store) GetPoolByCode(ctx context.Context, code string) (org.Pool, error) {
	row, err := s.q.GetPoolByCode(ctx, code)
	if err != nil {
		return org.Pool{}, mapMissing(err, org.ErrPoolNotFound, "postgres: get pool by code")
	}

	return toPool(row.ID, row.Code, row.Name, row.TenantID, row.CreatedAt, row.SuspendedAt, row.SuspendedReason), nil
}

// ListPools implements org.PoolStore.
func (s *Store) ListPools(ctx context.Context, page org.Page) ([]org.Pool, error) {
	rows, err := s.q.ListPools(
		ctx,
		tdb.ListPoolsParams{AfterID: page.After, PageLimit: int32(page.Limit)},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list pools: %w", err)
	}

	pools := make([]org.Pool, 0, len(rows))
	for _, row := range rows {
		pools = append(
			pools,
			toPool(row.ID, row.Code, row.Name, row.TenantID, row.CreatedAt, row.SuspendedAt, row.SuspendedReason),
		)
	}

	return pools, nil
}

// DeletePool implements org.PoolStore.
func (s *Store) DeletePool(ctx context.Context, id, deletedBy string) error {
	dependents, err := s.q.CountPoolDependents(ctx, id)
	if err != nil {
		return fmt.Errorf("postgres: count pool dependents: %w", err)
	}
	if dependents > 0 {
		return org.ErrPoolInUse
	}

	n, err := s.q.DeletePool(ctx, tdb.DeletePoolParams{ID: id, DeletedBy: pgUUID(deletedBy)})
	if err != nil {
		return platformOrWrap(err, "postgres: delete pool")
	}
	if n == 0 {
		return org.ErrPoolNotFound
	}

	return nil
}

// RenamePool implements org.PoolRenamer.
func (s *Store) RenamePool(ctx context.Context, id, name string) error {
	n, err := s.q.RenamePool(ctx, tdb.RenamePoolParams{ID: id, Name: name})
	if err != nil {
		return platformOrWrap(err, "postgres: rename pool")
	}
	if n == 0 {
		return org.ErrPoolNotFound
	}

	return nil
}

// GetPoolSettings implements org.SettingsStore.
func (s *Store) GetPoolSettings(ctx context.Context, poolID string) (org.PoolSettings, error) {
	row, err := s.q.GetPoolSettings(ctx, poolID)
	if err != nil {
		return org.PoolSettings{}, mapMissing(
			err, org.ErrPoolNotFound, "postgres: get pool settings",
		)
	}

	return org.PoolSettings{
		SessionScope: org.Scope(row.SessionScope),
		PATScopeMax:  org.Scope(row.PatScopeMax),
		AllowShared:  row.AllowShared,
	}, nil
}

// UpdatePoolSettings implements org.SettingsStore.
func (s *Store) UpdatePoolSettings(
	ctx context.Context, poolID string, settings org.PoolSettings,
) error {
	n, err := s.q.UpdatePoolSettings(ctx, tdb.UpdatePoolSettingsParams{
		ID:           poolID,
		SessionScope: string(settings.SessionScope),
		PatScopeMax:  string(settings.PATScopeMax),
		AllowShared:  settings.AllowShared,
	})
	if err != nil {
		return platformOrWrap(err, "postgres: update pool settings")
	}
	if n == 0 {
		return org.ErrPoolNotFound
	}

	return nil
}
