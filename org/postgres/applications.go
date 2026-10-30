package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

// CreateApplication implements org.ApplicationStore. It is platform work:
// the caller names the pool in app.PoolID, so no pool is read from the context.
// A tenant-scoped connection is held to its own pool by the row-level-security
// policy, not by this method.
func (s *Store) CreateApplication(ctx context.Context, app org.Application) (org.Application, error) {
	var created org.Application
	err := s.withinTx(ctx, func(ctx context.Context) error {
		if quotaErr := s.checkApplicationQuota(ctx, app.PoolID); quotaErr != nil {
			return quotaErr
		}
		row, err := s.q.InsertApplication(ctx, tdb.InsertApplicationParams{
			ID:                app.ID,
			Code:              app.Code,
			Name:              app.Name,
			Description:       pgkit.Text(app.Description),
			PoolID:            app.PoolID,
			RequireMembership: app.RequireMembership,
			IsRoot:            app.IsRoot,
		})
		if err != nil {
			switch {
			case pgerr.IsUniqueViolation(err):
				return org.ErrApplicationCodeTaken
			case pgerr.IsForeignKeyViolation(err):
				return org.ErrPoolNotFound
			case pgerr.HasCode(err, sqlstateTenantQuota):
				return org.ErrTenantQuotaExceeded
			case pgerr.HasCode(err, sqlstateRootApplication):
				return org.ErrRootApplicationPool
			case pgerr.HasCode(err, sqlstateInsufficientPrivilege):
				// The root guard, or the policy of a pool the connection does not act in.
				return org.ErrPlatformRoleRequired
			default:
				return fmt.Errorf("postgres: insert application: %w", err)
			}
		}
		created = toApplication(
			row.ID, row.Code, row.Name, row.Description, row.PoolID,
			row.RequireMembership, row.IsRoot, row.CreatedAt,
		)

		return nil
	})
	if err != nil {
		return org.Application{}, err
	}

	return created, nil
}

// checkApplicationQuota locks the tenant that owns poolID and refuses an application beyond its
// ceiling. The root tenant is exempt (ADR 0009).
func (s *Store) checkApplicationQuota(ctx context.Context, poolID string) error {
	pool, err := s.q.GetPool(ctx, poolID)
	if err != nil {
		return mapMissing(err, org.ErrPoolNotFound, "postgres: get pool for quota")
	}
	if pool.TenantID == org.RootTenantID {
		return nil
	}
	tenant, err := s.q.LockTenant(ctx, pool.TenantID)
	if err != nil {
		return mapMissing(err, org.ErrTenantNotFound, "postgres: lock tenant")
	}
	n, err := s.q.CountTenantApplications(ctx, pool.TenantID)
	if err != nil {
		return fmt.Errorf("postgres: count tenant applications: %w", err)
	}
	if n >= int64(tenant.MaxApplications) {
		return org.ErrTenantQuotaExceeded
	}

	return nil
}

// GetApplication implements org.ApplicationStore. It is scoped to the pool on
// the context; a platform caller reads any application by code with
// GetApplicationByCode.
func (s *Store) GetApplication(ctx context.Context, id string) (org.Application, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return org.Application{}, err
	}
	row, err := s.q.GetApplication(ctx, tdb.GetApplicationParams{ID: id, PoolID: pool})
	if err != nil {
		return org.Application{}, mapMissing(err, org.ErrApplicationNotFound, "postgres: get application")
	}

	return toApplication(
		row.ID, row.Code, row.Name, row.Description, row.PoolID,
		row.RequireMembership, row.IsRoot, row.CreatedAt,
	), nil
}

// GetApplicationPlatform implements org.ApplicationPlatformReader. It is not
// scoped to a pool: under row-level security only a role that bypasses the
// policy (the platform role) finds the row.
func (s *Store) GetApplicationPlatform(ctx context.Context, id string) (org.Application, error) {
	row, err := s.q.GetApplicationPlatform(ctx, id)
	if err != nil {
		return org.Application{}, mapMissing(
			err, org.ErrApplicationNotFound, "postgres: get application (platform)",
		)
	}
	if row.Deleted {
		return org.Application{}, org.ErrApplicationDeleted
	}

	return toApplication(
		row.ID, row.Code, row.Name, row.Description, row.PoolID,
		row.RequireMembership, row.IsRoot, row.CreatedAt,
	), nil
}

// GetApplicationByCode implements org.ApplicationStore. It is not scoped to
// the pool: it is how a caller learns which pool an application serves before it
// has one on the context. The row carries PoolID.
func (s *Store) GetApplicationByCode(ctx context.Context, code string) (org.Application, error) {
	row, err := s.q.GetApplicationByCode(ctx, code)
	if err != nil {
		return org.Application{}, mapMissing(
			err,
			org.ErrApplicationNotFound,
			"postgres: get application by code",
		)
	}

	return toApplication(
		row.ID, row.Code, row.Name, row.Description, row.PoolID,
		row.RequireMembership, row.IsRoot, row.CreatedAt,
	), nil
}

// ListApplications implements org.ApplicationStore, scoped to the pool on the
// context.
func (s *Store) ListApplications(ctx context.Context, page org.Page) ([]org.Application, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListApplications(
		ctx,
		tdb.ListApplicationsParams{AfterID: page.After, PageLimit: int32(page.Limit), PoolID: pool},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list applications: %w", err)
	}

	apps := make([]org.Application, 0, len(rows))
	for _, row := range rows {
		apps = append(apps, toApplication(
			row.ID, row.Code, row.Name, row.Description, row.PoolID,
			row.RequireMembership, row.IsRoot, row.CreatedAt,
		))
	}

	return apps, nil
}

// SetRequireMembership implements org.ApplicationStore.
func (s *Store) SetRequireMembership(ctx context.Context, id string, require bool) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.SetApplicationRequireMembership(ctx, tdb.SetApplicationRequireMembershipParams{
		ID: id, RequireMembership: require, PoolID: pool,
	})
	if err != nil {
		return fmt.Errorf("postgres: set require membership: %w", err)
	}
	if n == 0 {
		return org.ErrApplicationNotFound
	}

	return nil
}

// RepointApplication implements org.ApplicationStore: the pool change and
// the membership purge commit together. It is platform work (it takes an
// application out of one pool and into another), so it is not scoped to the pool
// on the context; a tenant connection is held by the policy. A Store bound to a
// caller's transaction (as the conformance harness builds it) has no pool of its
// own, so both statements run in that transaction instead of opening a second one.
func (s *Store) RepointApplication(ctx context.Context, id, poolID string) error {
	err := s.withinTx(ctx, func(ctx context.Context) error {
		return s.repoint(ctx, s.q, id, poolID)
	})
	if err != nil {
		if errors.Is(err, org.ErrPoolNotFound) || errors.Is(err, org.ErrApplicationNotFound) {
			return err
		}
		if pgerr.HasCode(err, sqlstateRootApplication) {
			return org.ErrRootApplicationPool
		}
		if pgerr.HasCode(err, sqlstateCrossTenantRepoint) {
			return org.ErrCrossTenantRepoint
		}

		return fmt.Errorf("postgres: repoint application: %w", err)
	}

	return nil
}

// repoint moves the application and drops its memberships through q. The
// memberships go first: they carry the pool, so an application that moved before
// them would break the composite foreign key that pins them to its pool.
func (*Store) repoint(ctx context.Context, q *tdb.Queries, id, poolID string) error {
	if err := q.DeleteMembershipsForApp(ctx, id); err != nil {
		return fmt.Errorf("drop memberships: %w", err)
	}

	n, err := q.RepointApplication(ctx, tdb.RepointApplicationParams{ID: id, PoolID: poolID})
	if err != nil {
		if pgerr.IsForeignKeyViolation(err) {
			return org.ErrPoolNotFound
		}

		return fmt.Errorf("repoint: %w", err)
	}
	if n == 0 {
		return org.ErrApplicationNotFound
	}

	return nil
}

// DeleteApplication implements org.ApplicationStore. The query refuses
// root applications, so a zero row count is disambiguated by a lookup.
func (s *Store) DeleteApplication(ctx context.Context, id, deletedBy string) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.DeleteApplication(
		ctx,
		tdb.DeleteApplicationParams{ID: id, DeletedBy: pgUUID(deletedBy), PoolID: pool},
	)
	if err != nil {
		return fmt.Errorf("postgres: delete application: %w", err)
	}
	if n > 0 {
		// Free the application's hosts. A failure here leaves them reserved but
		// harmless: ResolveHost reads the application and finds it gone.
		if err = s.q.DeleteApplicationHostsForApp(
			ctx, tdb.DeleteApplicationHostsForAppParams{AppID: id, PoolID: pool},
		); err != nil {
			return fmt.Errorf("postgres: free application hosts: %w", err)
		}

		return nil
	}

	app, err := s.GetApplication(ctx, id)
	if err != nil {
		return err
	}
	if app.IsRoot {
		return org.ErrApplicationProtected
	}

	return org.ErrApplicationNotFound
}

// UpdateApplication implements org.ApplicationEditor.
func (s *Store) UpdateApplication(ctx context.Context, id, name, description string) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.UpdateApplication(
		ctx,
		tdb.UpdateApplicationParams{ID: id, Name: name, Description: pgkit.Text(description), PoolID: pool},
	)
	if err != nil {
		return fmt.Errorf("postgres: update application: %w", err)
	}
	if n == 0 {
		return org.ErrApplicationNotFound
	}

	return nil
}

// GetApplicationPolicy implements org.SettingsStore.
func (s *Store) GetApplicationPolicy(
	ctx context.Context, appID, poolID string,
) (org.ApplicationPolicy, error) {
	isolated, err := s.q.GetApplicationPolicy(ctx, tdb.GetApplicationPolicyParams{
		ID: appID, PoolID: poolID,
	})
	if err != nil {
		return org.ApplicationPolicy{}, mapMissing(
			err, org.ErrApplicationNotFound, "postgres: get application policy",
		)
	}

	return org.ApplicationPolicy{Isolated: isolated}, nil
}

// UpdateApplicationPolicy implements org.SettingsStore.
func (s *Store) UpdateApplicationPolicy(ctx context.Context, appID, poolID string, isolated bool) error {
	n, err := s.q.UpdateApplicationPolicy(ctx, tdb.UpdateApplicationPolicyParams{
		ID: appID, PoolID: poolID, Isolated: isolated,
	})
	if err != nil {
		return fmt.Errorf("postgres: update application policy: %w", err)
	}
	if n == 0 {
		return org.ErrApplicationNotFound
	}

	return nil
}
