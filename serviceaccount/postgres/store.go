// Package postgres implements serviceaccount.Repository backed by PostgreSQL.
// SQL runs through the sqlc-generated code in db/; this file translates between
// the generated types and the domain types.
package postgres

import (
	"context"
	"fmt"
	"math"
	"time"

	"go.ralva.dev/identity/v3/scope"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/serviceaccount"
	sdb "go.ralva.dev/identity/v3/serviceaccount/postgres/db"
)

var (
	_ serviceaccount.Repository         = (*Store)(nil)
	_ serviceaccount.OverlapRotator     = (*Store)(nil)
	_ serviceaccount.ApplicationRevoker = (*Store)(nil)
	_ serviceaccount.Prefixer           = (*Store)(nil)
)

// Store implements serviceaccount.Repository.
type Store struct {
	q        *sdb.Queries
	settings []postgres.Setting
	required bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, instead of acting in scope.DefaultPoolID. Use it in a
// deployment with several pools, where a forgotten scope.WithPool would
// otherwise look in the wrong tenant.
func WithRequiredPool() Option {
	return func(s *Store) { s.required = true }
}

// WithRowLevelSecurity makes the store set the pool parameter that the policies of
// identity/migrations/rls read, on every call and transaction it runs. Use it once
// those policies are enabled; without them it only costs the extra statement.
func WithRowLevelSecurity() Option {
	return func(s *Store) { s.settings = []postgres.Setting{scope.PoolSetting, scope.TenantSetting} }
}

// pool returns the pool the call acts in: the one on its context, or the default
// one when there is none and the store does not require it.
func (s *Store) pool(ctx context.Context) (string, error) {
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
	s.q = sdb.New(postgres.NewContextDB(pool, s.settings...))

	return s
}

// Insert implements serviceaccount.Writer. The pool comes from the context and
// the composite foreign key pins it to the application, so an application of
// another pool is ErrUnknownApplication.
func (s *Store) Insert(ctx context.Context, rec serviceaccount.Record) (serviceaccount.Account, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return serviceaccount.Account{}, err
	}
	row, err := s.q.InsertServiceAccount(ctx, sdb.InsertServiceAccountParams{
		ID:         rec.ID,
		ClientID:   rec.ClientID,
		Name:       rec.Name,
		AppID:      rec.AppID,
		SecretHash: rec.SecretHash,
		PoolID:     pool,
	})
	if err != nil {
		if postgres.IsForeignKeyViolation(err) {
			return serviceaccount.Account{}, serviceaccount.ErrUnknownApplication
		}

		return serviceaccount.Account{}, fmt.Errorf("postgres: insert service account: %w", err)
	}

	return toAccount(row.ID, row.ClientID, row.Name, row.AppID, row.CreatedAt, row.LastUsedAt, row.RevokedAt), nil
}

// GetByClientID implements serviceaccount.Reader.
func (s *Store) GetByClientID(ctx context.Context, clientID string) (serviceaccount.Record, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return serviceaccount.Record{}, err
	}
	row, err := s.q.GetServiceAccountByClientID(
		ctx,
		sdb.GetServiceAccountByClientIDParams{ClientID: clientID, PoolID: pool},
	)
	if err != nil {
		return serviceaccount.Record{}, postgres.MapNoRows(
			err,
			serviceaccount.ErrNotFound,
			"postgres: get service account",
		)
	}

	return serviceaccount.Record{
		SecretHash:         row.SecretHash,
		PreviousSecretHash: row.PreviousSecretHash.String,
		PreviousUntil:      postgres.TimePtr(row.PreviousSecretUntil),
		LegacyClientID:     row.LegacyClientID.String,
		LegacyUntil:        postgres.TimePtr(row.LegacyUntil),
		Account: toAccount(
			row.ID,
			row.ClientID,
			row.Name,
			row.AppID,
			row.CreatedAt,
			row.LastUsedAt,
			row.RevokedAt,
		),
	}, nil
}

// SetSecretHashKeepPrevious implements serviceaccount.OverlapRotator.
func (s *Store) SetSecretHashKeepPrevious(ctx context.Context, id, newHash string, until time.Time) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.SetServiceAccountSecretHashKeepPrevious(ctx, sdb.SetServiceAccountSecretHashKeepPreviousParams{
		ID: id, SecretHash: newHash, PreviousUntil: postgres.Timestamptz(until), PoolID: pool,
	})
	if err != nil {
		return fmt.Errorf("postgres: rotate service account secret with overlap: %w", err)
	}
	if n == 0 {
		return serviceaccount.ErrNotFound
	}

	return nil
}

// RevokeApplication implements serviceaccount.ApplicationRevoker.
func (s *Store) RevokeApplication(ctx context.Context, appID string) (int, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return 0, err
	}
	n, err := s.q.RevokeApplicationServiceAccounts(
		ctx,
		sdb.RevokeApplicationServiceAccountsParams{AppID: appID, PoolID: pool},
	)
	if err != nil {
		return 0, fmt.Errorf("postgres: revoke application service accounts: %w", err)
	}

	return int(n), nil
}

// ListUnprefixed implements serviceaccount.Prefixer.
func (s *Store) ListUnprefixed(ctx context.Context, page serviceaccount.Page) ([]serviceaccount.Account, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListUnprefixedServiceAccounts(ctx, sdb.ListUnprefixedServiceAccountsParams{
		PoolID: pool, AfterID: page.After, PageLimit: int32(min(max(page.Limit, 0), math.MaxInt32)),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list unprefixed service accounts: %w", err)
	}
	out := make([]serviceaccount.Account, 0, len(rows))
	for _, row := range rows {
		out = append(
			out,
			toAccount(row.ID, row.ClientID, row.Name, row.AppID, row.CreatedAt, row.LastUsedAt, row.RevokedAt),
		)
	}

	return out, nil
}

// SetClientID implements serviceaccount.Prefixer.
func (s *Store) SetClientID(ctx context.Context, id, oldClientID, newClientID string, legacyUntil time.Time) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.SetServiceAccountClientID(ctx, sdb.SetServiceAccountClientIDParams{
		ID: id, OldClientID: oldClientID, NewClientID: newClientID,
		LegacyUntil: postgres.Timestamptz(legacyUntil), PoolID: pool,
	})
	if err != nil {
		return fmt.Errorf("postgres: set service account client id: %w", err)
	}
	if n == 0 {
		return serviceaccount.ErrNotFound
	}

	return nil
}

// List implements serviceaccount.Reader.
func (s *Store) List(ctx context.Context, appID string, page serviceaccount.Page) ([]serviceaccount.Account, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListServiceAccounts(ctx, sdb.ListServiceAccountsParams{
		AppID: appID, PoolID: pool, AfterID: page.After, PageLimit: int32(min(max(page.Limit, 0), math.MaxInt32)),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list service accounts: %w", err)
	}

	out := make([]serviceaccount.Account, 0, len(rows))
	for _, row := range rows {
		out = append(
			out,
			toAccount(row.ID, row.ClientID, row.Name, row.AppID, row.CreatedAt, row.LastUsedAt, row.RevokedAt),
		)
	}

	return out, nil
}

// SetSecretHash implements serviceaccount.Writer.
func (s *Store) SetSecretHash(ctx context.Context, id, secretHash string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.SetServiceAccountSecretHash(
		ctx,
		sdb.SetServiceAccountSecretHashParams{ID: id, SecretHash: secretHash, PoolID: pool},
	)
	if err != nil {
		return fmt.Errorf("postgres: set service account secret: %w", err)
	}
	if n == 0 {
		return serviceaccount.ErrNotFound
	}

	return nil
}

// Revoke implements serviceaccount.Writer.
func (s *Store) Revoke(ctx context.Context, id string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	n, err := s.q.RevokeServiceAccount(ctx, sdb.RevokeServiceAccountParams{ID: id, PoolID: pool})
	if err != nil {
		return fmt.Errorf("postgres: revoke service account: %w", err)
	}
	if n == 0 {
		return serviceaccount.ErrNotFound
	}

	return nil
}

// TouchLastUsed implements serviceaccount.Writer.
func (s *Store) TouchLastUsed(ctx context.Context, id string, at time.Time) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	if err := s.q.TouchServiceAccountLastUsed(ctx, sdb.TouchServiceAccountLastUsedParams{
		ID: id, At: postgres.Timestamptz(at), PoolID: pool,
	}); err != nil {
		return fmt.Errorf("postgres: touch service account: %w", err)
	}

	return nil
}

// toAccount maps the generated columns onto the domain model.
func toAccount(
	id, clientID, name, appID string, created, lastUsed, revoked pgtype.Timestamptz,
) serviceaccount.Account {
	return serviceaccount.Account{
		ID:         id,
		ClientID:   clientID,
		Name:       name,
		AppID:      appID,
		CreatedAt:  created.Time.UTC(),
		LastUsedAt: postgres.TimePtr(lastUsed),
		RevokedAt:  postgres.TimePtr(revoked),
	}
}
