// Package postgres implements org.Repository backed by PostgreSQL. SQL runs
// through the sqlc-generated code in db/; this file translates between the
// generated types and the domain types.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
)

var (
	_ org.Repository        = (*Store)(nil)
	_ org.MembershipLister  = (*Store)(nil)
	_ org.PoolRenamer       = (*Store)(nil)
	_ org.ApplicationEditor = (*Store)(nil)
)

// Store implements org.Repository.
type Store struct {
	q          *tdb.Queries
	transactor *pgkit.Transactor
	settings   []pgkit.Setting
	required   bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every tenant-scoped call fail with scope.ErrNoPool when
// its context carries no pool, instead of acting in scope.DefaultPoolID. The
// pool administration (pools, creating an application, moving one between pools
// and resolving one by code) is platform work and takes no pool either way.
func WithRequiredPool() Option { return func(s *Store) { s.required = true } }

// WithRowLevelSecurity makes the store set the pool parameter that the policies of
// identity/migrations/rls read, on every call and transaction it runs. Use it once
// those policies are enabled; without them it only costs the extra statement.
func WithRowLevelSecurity() Option {
	return func(s *Store) { s.settings = []pgkit.Setting{scope.PoolSetting, scope.TenantSetting} }
}

// pool returns the pool a tenant-scoped call acts in: the one on its context, or
// the default one when there is none and the store does not require it.
func (s *Store) poolOf(ctx context.Context) (string, error) {
	if s.required {
		//nolint:wrapcheck // the sentinel is the contract; callers match it with errors.Is
		return scope.RequirePool(ctx)
	}

	return scope.Pool(ctx), nil
}

// NewStore constructs a Store over pool.
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{}
	for _, opt := range opts {
		opt(s)
	}
	s.q = tdb.New(pgkit.NewContextDB(pool, s.settings...))
	s.transactor = pgkit.NewTransactor(pool, s.settings...)

	return s
}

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

// Grant implements org.MembershipStore. The membership is written in the
// pool on the context, and the composite foreign keys pin both parents to it: an
// application of another pool is ErrApplicationNotFound and a user of another
// pool is ErrUserNotFound.
func (s *Store) Grant(ctx context.Context, userID, appID, grantedBy string) (org.Membership, error) {
	if _, err := s.GetApplication(ctx, appID); err != nil {
		return org.Membership{}, err
	}
	pool, err := s.poolOf(ctx)
	if err != nil {
		return org.Membership{}, err
	}
	row, err := s.q.UpsertMembership(
		ctx,
		tdb.UpsertMembershipParams{UserID: userID, AppID: appID, GrantedBy: grantedBy, PoolID: pool},
	)
	if err != nil {
		if pgerr.IsForeignKeyViolation(err) {
			return org.Membership{}, org.ErrUserNotFound
		}

		return org.Membership{}, fmt.Errorf("postgres: grant membership: %w", err)
	}

	return toMembership(row.UserID, row.AppID, row.Status, row.GrantedBy, row.GrantedAt), nil
}

// SetStatus implements org.MembershipStore.
func (s *Store) SetStatus(ctx context.Context, userID, appID string, status org.MembershipStatus) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.SetMembershipStatus(ctx, tdb.SetMembershipStatusParams{
		UserID: userID, AppID: appID, Status: string(status), PoolID: pool,
	})
	if err != nil {
		return fmt.Errorf("postgres: set membership status: %w", err)
	}
	if n == 0 {
		return org.ErrMembershipNotFound
	}

	return nil
}

// GetMembership implements org.MembershipStore.
func (s *Store) GetMembership(ctx context.Context, userID, appID string) (org.Membership, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return org.Membership{}, err
	}
	row, err := s.q.GetMembership(
		ctx,
		tdb.GetMembershipParams{UserID: userID, AppID: appID, PoolID: pool},
	)
	if err != nil {
		return org.Membership{}, mapMissing(err, org.ErrMembershipNotFound, "postgres: get membership")
	}

	return toMembership(row.UserID, row.AppID, row.Status, row.GrantedBy, row.GrantedAt), nil
}

// ListMemberships implements org.MembershipLister.
func (s *Store) ListMemberships(ctx context.Context, appID string, page org.Page) ([]org.Membership, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListMemberships(ctx, tdb.ListMembershipsParams{
		AppID: appID, AfterID: page.After, PageLimit: int32(page.Limit), PoolID: pool,
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list memberships: %w", err)
	}

	members := make([]org.Membership, 0, len(rows))
	for _, row := range rows {
		members = append(members, toMembership(row.UserID, row.AppID, row.Status, row.GrantedBy, row.GrantedAt))
	}

	return members, nil
}

// CountMemberships implements org.MembershipLister.
func (s *Store) CountMemberships(ctx context.Context, appID string) (int, error) {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return 0, err
	}
	n, err := s.q.CountMemberships(ctx, tdb.CountMembershipsParams{AppID: appID, PoolID: pool})
	if err != nil {
		return 0, fmt.Errorf("postgres: count memberships: %w", err)
	}

	return int(n), nil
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

// Revoke implements org.MembershipStore.
func (s *Store) Revoke(ctx context.Context, userID, appID string) error {
	pool, err := s.poolOf(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.DeleteMembership(
		ctx,
		tdb.DeleteMembershipParams{UserID: userID, AppID: appID, PoolID: pool},
	)
	if err != nil {
		return fmt.Errorf("postgres: revoke membership: %w", err)
	}
	if n == 0 {
		return org.ErrMembershipNotFound
	}

	return nil
}

// mapMissing turns a no-rows error into the domain sentinel.
func mapMissing(err, sentinel error, op string) error {
	return pgkit.MapNoRows(err, sentinel, op)
}

// pgUUID converts an optional uuid string (empty means unset).
func pgUUID(s string) pgtype.UUID {
	if s == "" {
		return pgtype.UUID{}
	}

	return pgkit.UUID(s)
}

// toPool maps the generated columns onto the domain model.
func toPool(
	id, code, name, tenantID string, created, suspendedAt pgtype.Timestamptz, suspendedReason pgtype.Text,
) org.Pool {
	return org.Pool{
		ID: id, Code: code, Name: name, TenantID: tenantID, CreatedAt: timeOf(created),
		SuspendedAt: pgkit.TimePtr(suspendedAt), SuspendedReason: suspendedReason.String,
	}
}

// toApplication maps the generated columns onto the domain model.
func toApplication(
	id, code, name string, description pgtype.Text, poolID string,
	requireMembership, isSystem bool, created pgtype.Timestamptz,
) org.Application {
	return org.Application{
		ID:                id,
		Code:              code,
		Name:              name,
		Description:       description.String,
		PoolID:            poolID,
		RequireMembership: requireMembership,
		IsRoot:            isSystem,
		CreatedAt:         timeOf(created),
	}
}

// toHost maps the generated columns onto the domain model.
func toHost(host, appID, poolID string, created pgtype.Timestamptz) org.ApplicationHost {
	return org.ApplicationHost{Host: host, AppID: appID, PoolID: poolID, CreatedAt: timeOf(created)}
}

// toMembership maps the generated columns onto the domain model.
func toMembership(userID, appID, status, grantedBy string, grantedAt pgtype.Timestamptz) org.Membership {
	return org.Membership{
		UserID:    userID,
		AppID:     appID,
		Status:    org.MembershipStatus(status),
		GrantedBy: grantedBy,
		GrantedAt: timeOf(grantedAt),
	}
}

// timeOf returns the UTC time of a timestamptz.
func timeOf(t pgtype.Timestamptz) time.Time {
	return t.Time.UTC()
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

// CreateApproval implements org.ApprovalStore.
func (s *Store) CreateApproval(ctx context.Context, a org.Approval) (org.Approval, error) {
	var target *string
	if a.TargetID != "" {
		target = &a.TargetID
	}
	row, err := s.q.InsertApproval(ctx, tdb.InsertApprovalParams{
		ID:                a.ID,
		PoolID:            a.PoolID,
		Operation:         string(a.Operation),
		TargetID:          pgkit.OptUUID(target),
		FromValue:         a.FromValue,
		ToValue:           a.ToValue,
		RequestedBy:       a.RequestedBy,
		RequiredApprovals: int32(a.RequiredApprovals),
		ExpiresAt:         pgkit.Timestamptz(a.ExpiresAt),
	})
	if err != nil {
		return org.Approval{}, fmt.Errorf("postgres: create approval: %w", err)
	}

	return toApproval(row), nil
}

// GetApproval implements org.ApprovalStore.
func (s *Store) GetApproval(ctx context.Context, id, poolID string) (org.Approval, error) {
	row, err := s.q.GetApproval(ctx, tdb.GetApprovalParams{ID: id, PoolID: poolID})
	if err != nil {
		return org.Approval{}, mapMissing(err, org.ErrApprovalNotFound, "postgres: get approval")
	}

	return toApproval(row), nil
}

// ListApprovals implements org.ApprovalStore.
func (s *Store) ListApprovals(
	ctx context.Context, poolID string, status org.ApprovalStatus,
) ([]org.Approval, error) {
	rows, err := s.q.ListApprovals(ctx, tdb.ListApprovalsParams{
		PoolID: poolID, Status: string(status),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list approvals: %w", err)
	}
	out := make([]org.Approval, len(rows))
	for i, row := range rows {
		out[i] = toApproval(row)
	}

	return out, nil
}

// AddVote implements org.ApprovalStore.
func (s *Store) AddVote(ctx context.Context, v org.ApprovalVote) (int, error) {
	n, err := s.q.InsertApprovalVote(ctx, tdb.InsertApprovalVoteParams{
		ApprovalID: v.ApprovalID, PoolID: v.PoolID, ActorID: v.ActorID, Decision: string(v.Decision),
	})
	if err != nil {
		return 0, fmt.Errorf("postgres: add approval vote: %w", err)
	}
	if n == 0 {
		return 0, org.ErrAlreadyVoted
	}
	approvals, err := s.q.CountApproveVotes(ctx, tdb.CountApproveVotesParams{
		ApprovalID: v.ApprovalID, PoolID: v.PoolID,
	})
	if err != nil {
		return 0, fmt.Errorf("postgres: count approval votes: %w", err)
	}

	return int(approvals), nil
}

// DecideApproval implements org.ApprovalStore.
func (s *Store) DecideApproval(
	ctx context.Context, id, poolID string, status org.ApprovalStatus, at time.Time,
) error {
	n, err := s.q.DecideApproval(ctx, tdb.DecideApprovalParams{
		ID: id, PoolID: poolID, Status: string(status), DecidedAt: pgkit.Timestamptz(at),
	})
	if err != nil {
		return fmt.Errorf("postgres: decide approval: %w", err)
	}
	if n == 0 {
		return org.ErrApprovalNotAllowed
	}

	return nil
}

// toApproval maps the generated columns onto the domain request.
func toApproval(row tdb.PoolSettingApproval) org.Approval {
	var target string
	if row.TargetID.Valid {
		target = uuid.UUID(row.TargetID.Bytes).String()
	}

	return org.Approval{
		ID:                row.ID,
		PoolID:            row.PoolID,
		Operation:         org.ApprovalOperation(row.Operation),
		TargetID:          target,
		FromValue:         row.FromValue,
		ToValue:           row.ToValue,
		RequestedBy:       row.RequestedBy,
		RequiredApprovals: int(row.RequiredApprovals),
		Status:            org.ApprovalStatus(row.Status),
		CreatedAt:         row.CreatedAt.Time,
		ExpiresAt:         row.ExpiresAt.Time,
		DecidedAt:         pgkit.TimePtr(row.DecidedAt),
	}
}
