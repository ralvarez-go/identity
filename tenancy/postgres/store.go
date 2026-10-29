// Package postgres implements tenancy.Repository backed by PostgreSQL. SQL runs
// through the sqlc-generated code in db/; this file translates between the
// generated types and the domain types.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ralvarezdev/identity/v2/scope"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/pgkit"
	"github.com/ralvarezdev/pgkit/pgerr"

	"github.com/ralvarezdev/identity/v2/tenancy"
	tdb "github.com/ralvarezdev/identity/v2/tenancy/postgres/db"
)

var (
	_ tenancy.Repository        = (*Store)(nil)
	_ tenancy.MembershipLister  = (*Store)(nil)
	_ tenancy.PoolRenamer       = (*Store)(nil)
	_ tenancy.ApplicationEditor = (*Store)(nil)
)

// Store implements tenancy.Repository.
type Store struct {
	pool     *pgxpool.Pool
	q        *tdb.Queries
	settings []pgkit.Setting
}

// Option configures a Store.
type Option func(*Store)

// WithRowLevelSecurity makes the store set the pool parameter that the policies of
// identity/migrations/rls read, on every call and transaction it runs. Use it once
// those policies are enabled; without them it only costs the extra statement.
func WithRowLevelSecurity() Option {
	return func(s *Store) { s.settings = []pgkit.Setting{scope.PoolSetting} }
}

// NewStore constructs a Store over pool.
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{pool: pool}
	for _, opt := range opts {
		opt(s)
	}
	s.q = tdb.New(pgkit.NewContextDB(pool, s.settings...))

	return s
}

// CreatePool implements tenancy.PoolStore.
func (s *Store) CreatePool(ctx context.Context, p tenancy.Pool) (tenancy.Pool, error) {
	row, err := s.q.InsertPool(ctx, tdb.InsertPoolParams{ID: p.ID, Code: p.Code, Name: p.Name})
	if err != nil {
		if pgerr.IsUniqueViolation(err) {
			return tenancy.Pool{}, tenancy.ErrPoolCodeTaken
		}

		return tenancy.Pool{}, fmt.Errorf("postgres: insert pool: %w", err)
	}

	return toPool(row.ID, row.Code, row.Name, row.CreatedAt), nil
}

// GetPool implements tenancy.PoolStore.
func (s *Store) GetPool(ctx context.Context, id string) (tenancy.Pool, error) {
	row, err := s.q.GetPool(ctx, id)
	if err != nil {
		return tenancy.Pool{}, mapMissing(err, tenancy.ErrPoolNotFound, "postgres: get pool")
	}

	return toPool(row.ID, row.Code, row.Name, row.CreatedAt), nil
}

// GetPoolByCode implements tenancy.PoolStore.
func (s *Store) GetPoolByCode(ctx context.Context, code string) (tenancy.Pool, error) {
	row, err := s.q.GetPoolByCode(ctx, code)
	if err != nil {
		return tenancy.Pool{}, mapMissing(err, tenancy.ErrPoolNotFound, "postgres: get pool by code")
	}

	return toPool(row.ID, row.Code, row.Name, row.CreatedAt), nil
}

// ListPools implements tenancy.PoolStore.
func (s *Store) ListPools(ctx context.Context, page tenancy.Page) ([]tenancy.Pool, error) {
	rows, err := s.q.ListPools(
		ctx,
		tdb.ListPoolsParams{AfterID: page.After, PageLimit: int32(page.Limit)},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list pools: %w", err)
	}

	pools := make([]tenancy.Pool, 0, len(rows))
	for _, row := range rows {
		pools = append(pools, toPool(row.ID, row.Code, row.Name, row.CreatedAt))
	}

	return pools, nil
}

// DeletePool implements tenancy.PoolStore.
func (s *Store) DeletePool(ctx context.Context, id, deletedBy string) error {
	dependents, err := s.q.CountPoolDependents(ctx, id)
	if err != nil {
		return fmt.Errorf("postgres: count pool dependents: %w", err)
	}
	if dependents > 0 {
		return tenancy.ErrPoolInUse
	}

	n, err := s.q.DeletePool(ctx, tdb.DeletePoolParams{ID: id, DeletedBy: pgUUID(deletedBy)})
	if err != nil {
		return fmt.Errorf("postgres: delete pool: %w", err)
	}
	if n == 0 {
		return tenancy.ErrPoolNotFound
	}

	return nil
}

// CreateApplication implements tenancy.ApplicationStore.
func (s *Store) CreateApplication(ctx context.Context, app tenancy.Application) (tenancy.Application, error) {
	row, err := s.q.InsertApplication(ctx, tdb.InsertApplicationParams{
		ID:                app.ID,
		Code:              app.Code,
		Name:              app.Name,
		Description:       pgkit.Text(app.Description),
		PoolID:            app.PoolID,
		RequireMembership: app.RequireMembership,
		IsSystem:          app.IsSystem,
	})
	if err != nil {
		switch {
		case pgerr.IsUniqueViolation(err):
			return tenancy.Application{}, tenancy.ErrApplicationCodeTaken
		case pgerr.IsForeignKeyViolation(err):
			return tenancy.Application{}, tenancy.ErrPoolNotFound
		default:
			return tenancy.Application{}, fmt.Errorf("postgres: insert application: %w", err)
		}
	}

	return toApplication(
		row.ID, row.Code, row.Name, row.Description, row.PoolID,
		row.RequireMembership, row.IsSystem, row.CreatedAt,
	), nil
}

// GetApplication implements tenancy.ApplicationStore.
func (s *Store) GetApplication(ctx context.Context, id string) (tenancy.Application, error) {
	row, err := s.q.GetApplication(ctx, id)
	if err != nil {
		return tenancy.Application{}, mapMissing(err, tenancy.ErrApplicationNotFound, "postgres: get application")
	}

	return toApplication(
		row.ID, row.Code, row.Name, row.Description, row.PoolID,
		row.RequireMembership, row.IsSystem, row.CreatedAt,
	), nil
}

// GetApplicationByCode implements tenancy.ApplicationStore.
func (s *Store) GetApplicationByCode(ctx context.Context, code string) (tenancy.Application, error) {
	row, err := s.q.GetApplicationByCode(ctx, code)
	if err != nil {
		return tenancy.Application{}, mapMissing(
			err,
			tenancy.ErrApplicationNotFound,
			"postgres: get application by code",
		)
	}

	return toApplication(
		row.ID, row.Code, row.Name, row.Description, row.PoolID,
		row.RequireMembership, row.IsSystem, row.CreatedAt,
	), nil
}

// ListApplications implements tenancy.ApplicationStore.
func (s *Store) ListApplications(ctx context.Context, page tenancy.Page) ([]tenancy.Application, error) {
	rows, err := s.q.ListApplications(
		ctx,
		tdb.ListApplicationsParams{AfterID: page.After, PageLimit: int32(page.Limit)},
	)
	if err != nil {
		return nil, fmt.Errorf("postgres: list applications: %w", err)
	}

	apps := make([]tenancy.Application, 0, len(rows))
	for _, row := range rows {
		apps = append(apps, toApplication(
			row.ID, row.Code, row.Name, row.Description, row.PoolID,
			row.RequireMembership, row.IsSystem, row.CreatedAt,
		))
	}

	return apps, nil
}

// SetRequireMembership implements tenancy.ApplicationStore.
func (s *Store) SetRequireMembership(ctx context.Context, id string, require bool) error {
	n, err := s.q.SetApplicationRequireMembership(ctx, tdb.SetApplicationRequireMembershipParams{
		ID: id, RequireMembership: require,
	})
	if err != nil {
		return fmt.Errorf("postgres: set require membership: %w", err)
	}
	if n == 0 {
		return tenancy.ErrApplicationNotFound
	}

	return nil
}

// RepointApplication implements tenancy.ApplicationStore: the pool change and
// the membership purge commit together. A Store bound to a caller's
// transaction (as the conformance harness builds it) has no pool of its own,
// so both statements run in that transaction instead of opening a second one.
func (s *Store) RepointApplication(ctx context.Context, id, poolID string) error {
	var err error
	if s.pool == nil {
		err = s.repoint(ctx, s.q, id, poolID)
	} else {
		err = pgkit.NewTransactor(s.pool, s.settings...).WithinTx(ctx, func(ctx context.Context) error {
			return s.repoint(ctx, s.q, id, poolID)
		})
	}
	if err != nil {
		if errors.Is(err, tenancy.ErrPoolNotFound) || errors.Is(err, tenancy.ErrApplicationNotFound) {
			return err
		}

		return fmt.Errorf("postgres: repoint application: %w", err)
	}

	return nil
}

// repoint moves the application and drops its memberships through q.
func (*Store) repoint(ctx context.Context, q *tdb.Queries, id, poolID string) error {
	n, err := q.RepointApplication(ctx, tdb.RepointApplicationParams{ID: id, PoolID: poolID})
	if err != nil {
		if pgerr.IsForeignKeyViolation(err) {
			return tenancy.ErrPoolNotFound
		}

		return fmt.Errorf("repoint: %w", err)
	}
	if n == 0 {
		return tenancy.ErrApplicationNotFound
	}

	if err := q.DeleteMembershipsForApp(ctx, id); err != nil {
		return fmt.Errorf("drop memberships: %w", err)
	}

	return nil
}

// DeleteApplication implements tenancy.ApplicationStore. The query refuses
// system applications, so a zero row count is disambiguated by a lookup.
func (s *Store) DeleteApplication(ctx context.Context, id, deletedBy string) error {
	n, err := s.q.DeleteApplication(ctx, tdb.DeleteApplicationParams{ID: id, DeletedBy: pgUUID(deletedBy)})
	if err != nil {
		return fmt.Errorf("postgres: delete application: %w", err)
	}
	if n > 0 {
		return nil
	}

	app, err := s.GetApplication(ctx, id)
	if err != nil {
		return err
	}
	if app.IsSystem {
		return tenancy.ErrApplicationProtected
	}

	return tenancy.ErrApplicationNotFound
}

// Grant implements tenancy.MembershipStore.
func (s *Store) Grant(ctx context.Context, userID, appID, grantedBy string) (tenancy.Membership, error) {
	row, err := s.q.UpsertMembership(
		ctx,
		tdb.UpsertMembershipParams{UserID: userID, AppID: appID, GrantedBy: grantedBy},
	)
	if err != nil {
		if pgerr.IsForeignKeyViolation(err) {
			return tenancy.Membership{}, tenancy.ErrApplicationNotFound
		}

		return tenancy.Membership{}, fmt.Errorf("postgres: grant membership: %w", err)
	}

	return toMembership(row), nil
}

// SetStatus implements tenancy.MembershipStore.
func (s *Store) SetStatus(ctx context.Context, userID, appID string, status tenancy.MembershipStatus) error {
	n, err := s.q.SetMembershipStatus(ctx, tdb.SetMembershipStatusParams{
		UserID: userID, AppID: appID, Status: string(status),
	})
	if err != nil {
		return fmt.Errorf("postgres: set membership status: %w", err)
	}
	if n == 0 {
		return tenancy.ErrMembershipNotFound
	}

	return nil
}

// GetMembership implements tenancy.MembershipStore.
func (s *Store) GetMembership(ctx context.Context, userID, appID string) (tenancy.Membership, error) {
	row, err := s.q.GetMembership(ctx, tdb.GetMembershipParams{UserID: userID, AppID: appID})
	if err != nil {
		return tenancy.Membership{}, mapMissing(err, tenancy.ErrMembershipNotFound, "postgres: get membership")
	}

	return toMembership(row), nil
}

// ListMemberships implements tenancy.MembershipLister.
func (s *Store) ListMemberships(ctx context.Context, appID string, page tenancy.Page) ([]tenancy.Membership, error) {
	rows, err := s.q.ListMemberships(ctx, tdb.ListMembershipsParams{
		AppID: appID, AfterID: page.After, PageLimit: int32(page.Limit),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list memberships: %w", err)
	}

	members := make([]tenancy.Membership, 0, len(rows))
	for _, row := range rows {
		members = append(members, toMembership(row))
	}

	return members, nil
}

// CountMemberships implements tenancy.MembershipLister.
func (s *Store) CountMemberships(ctx context.Context, appID string) (int, error) {
	n, err := s.q.CountMemberships(ctx, appID)
	if err != nil {
		return 0, fmt.Errorf("postgres: count memberships: %w", err)
	}

	return int(n), nil
}

// RenamePool implements tenancy.PoolRenamer.
func (s *Store) RenamePool(ctx context.Context, id, name string) error {
	n, err := s.q.RenamePool(ctx, tdb.RenamePoolParams{ID: id, Name: name})
	if err != nil {
		return fmt.Errorf("postgres: rename pool: %w", err)
	}
	if n == 0 {
		return tenancy.ErrPoolNotFound
	}

	return nil
}

// UpdateApplication implements tenancy.ApplicationEditor.
func (s *Store) UpdateApplication(ctx context.Context, id, name, description string) error {
	n, err := s.q.UpdateApplication(
		ctx,
		tdb.UpdateApplicationParams{ID: id, Name: name, Description: pgkit.Text(description)},
	)
	if err != nil {
		return fmt.Errorf("postgres: update application: %w", err)
	}
	if n == 0 {
		return tenancy.ErrApplicationNotFound
	}

	return nil
}

// Revoke implements tenancy.MembershipStore.
func (s *Store) Revoke(ctx context.Context, userID, appID string) error {
	n, err := s.q.DeleteMembership(ctx, tdb.DeleteMembershipParams{UserID: userID, AppID: appID})
	if err != nil {
		return fmt.Errorf("postgres: revoke membership: %w", err)
	}
	if n == 0 {
		return tenancy.ErrMembershipNotFound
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
func toPool(id, code, name string, created pgtype.Timestamptz) tenancy.Pool {
	return tenancy.Pool{ID: id, Code: code, Name: name, CreatedAt: timeOf(created)}
}

// toApplication maps the generated columns onto the domain model.
func toApplication(
	id, code, name string, description pgtype.Text, poolID string,
	requireMembership, isSystem bool, created pgtype.Timestamptz,
) tenancy.Application {
	return tenancy.Application{
		ID:                id,
		Code:              code,
		Name:              name,
		Description:       description.String,
		PoolID:            poolID,
		RequireMembership: requireMembership,
		IsSystem:          isSystem,
		CreatedAt:         timeOf(created),
	}
}

// toMembership maps a generated membership row onto the domain model.
func toMembership(row tdb.AppMembership) tenancy.Membership {
	return tenancy.Membership{
		UserID:    row.UserID,
		AppID:     row.AppID,
		Status:    tenancy.MembershipStatus(row.Status),
		GrantedBy: row.GrantedBy,
		GrantedAt: timeOf(row.GrantedAt),
	}
}

// timeOf returns the UTC time of a timestamptz.
func timeOf(t pgtype.Timestamptz) time.Time {
	return t.Time.UTC()
}
