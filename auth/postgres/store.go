// Package postgres implements all Postgres-backed auth store ports in a single
// Store type: AccessTokenStore, RefreshTokenStore, OTTStore, BackupCodeStore,
// RoleStore, UserRoleStore, PermissionStore, and CredentialStore.
//
// A single *Store value satisfies all eight interfaces; wire it once in main
// and pass the same pointer wherever each interface is required (spec §7).
// SQL is executed via sqlc-generated code in the db/ subdirectory.
package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"go.ralva.dev/identity/v3/scope"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/auth"
	adb "go.ralva.dev/identity/v3/auth/postgres/db"
)

// Store also implements the optional pool-wide session surface.
var _ auth.PoolSessionStore = (*Store)(nil)

// Store also implements the optional access-token owner lookup Logout scopes by pool with.
var _ auth.AccessTokenOwnerFinder = (*Store)(nil)

// Store implements AccessTokenStore, RefreshTokenStore, OTTStore,
// BackupCodeStore, RoleStore, UserRoleStore, PermissionStore, and
// CredentialStore backed by PostgreSQL. A single *Store pointer satisfies all
// eight interfaces.
type Store struct {
	q        *adb.Queries
	pool     *pgxpool.Pool
	settings []postgres.Setting
	required bool
}

// Option configures a Store.
type Option func(*Store)

// requiredPoolDB refuses every query made without a pool on the context. It
// sits under the sqlc-generated Queries, so every method of the store is
// covered without repeating a guard, and an error it returns is wrapped by the
// method that issued the query (errors.Is finds scope.ErrNoPool).
type requiredPoolDB struct {
	postgres.DBTX
}

// errorBatchResults is a pgx.BatchResults that reports err on every operation.
type errorBatchResults struct{ err error }

// errorRow is a pgx.Row that reports err on Scan.
type errorRow struct{ err error }

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, instead of letting the query run against the default pool on
// the context. Use it in a deployment with several pools: it is the Go-side
// half of the isolation, so a forgotten scope.WithPool refuses even with the
// policies off.
func WithRequiredPool() Option {
	return func(s *Store) {
		s.required = true
	}
}

// RequiresPool reports whether WithRequiredPool was set. identity.New checks it
// in multi-pool mode.
func (s *Store) RequiresPool() bool {
	return s.required
}

// WithRowLevelSecurity makes the store set the pool parameter that the policies of
// identity/migrations/rls read, on every call and transaction it runs. Use it once
// those policies are enabled; without them it only costs the extra statement.
func WithRowLevelSecurity() Option {
	return func(s *Store) {
		s.settings = []postgres.Setting{scope.PoolSetting, scope.TenantSetting}
	}
}

// NewStore constructs a Store. pool must be configured with the identity_svc
// Postgres role that has grants on all identity tables (spec §8).
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{pool: pool}
	for _, opt := range opts {
		opt(s)
	}
	var db postgres.DBTX = pool
	if s.required {
		db = requiredPoolDB{DBTX: db}
	}
	s.q = adb.New(postgres.NewContextDB(db, s.settings...))

	return s
}

// applicationOn returns the application the call acts for, or "" when the
// context carries none. An empty value in the read queries means "any
// application of the pool": a single-pool deployment that has not adopted the
// scope keeps working, while a call that names an application is filtered.
func applicationOn(ctx context.Context) string {
	if scope.HasApplication(ctx) {
		return scope.ApplicationID(ctx)
	}

	return ""
}

// applicationFor returns appID when the caller named one, or the oldest live
// application of userID's pool when it did not. Production paths always name
// one; the fallback keeps single-pool callers and fixtures working, and the
// composite foreign key still proves the application belongs to the pool.
func (s *Store) applicationFor(ctx context.Context, userID, appID string) (string, error) {
	if appID != "" {
		return appID, nil
	}
	id, err := s.q.PickApplicationForUser(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("postgres: pick application for user: %w", err)
	}

	return id, nil
}

// Exec implements postgres.DBTX.
func (d requiredPoolDB) Exec(
	ctx context.Context, sql string, args ...any,
) (pgconn.CommandTag, error) {
	if !scope.HasPool(ctx) {
		return pgconn.CommandTag{}, scope.ErrNoPool
	}

	return d.DBTX.Exec(ctx, sql, args...)
}

// Query implements postgres.DBTX.
//
//nolint:ireturn // pgx exposes the interface, not a concrete type
func (d requiredPoolDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if !scope.HasPool(ctx) {
		return nil, scope.ErrNoPool
	}

	return d.DBTX.Query(ctx, sql, args...)
}

// QueryRow implements postgres.DBTX.
//
//nolint:ireturn // pgx exposes the interface, not a concrete type
func (d requiredPoolDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if !scope.HasPool(ctx) {
		return errorRow{err: scope.ErrNoPool}
	}

	return d.DBTX.QueryRow(ctx, sql, args...)
}

// SendBatch implements postgres.BatchSender, which postgres.NewContextDB needs to
// apply the pool setting in the same round trip as the query. The no-pool
// refusal happens in Exec, Query and QueryRow before a batch is sent; with
// row-level security on, the setting path goes through here instead, so it
// refuses too.
//
//nolint:ireturn // pgx exposes the interface, not a concrete type
func (d requiredPoolDB) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	if !scope.HasPool(ctx) {
		return errorBatchResults{err: scope.ErrNoPool}
	}

	sender, ok := d.DBTX.(postgres.BatchSender)
	if !ok {
		return errorBatchResults{err: fmt.Errorf("postgres: %T cannot send a batch", d.DBTX)}
	}

	return sender.SendBatch(ctx, b)
}

// Exec implements pgx.BatchResults.
func (r errorBatchResults) Exec() (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, r.err
}

// Query implements pgx.BatchResults.
//
//nolint:ireturn // pgx exposes the interface, not a concrete type
func (r errorBatchResults) Query() (pgx.Rows, error) {
	return nil, r.err
}

// QueryRow implements pgx.BatchResults.
//
//nolint:ireturn // pgx exposes the interface, not a concrete type
func (r errorBatchResults) QueryRow() pgx.Row {
	return errorRow(r)
}

// Close implements pgx.BatchResults.
// Tx returns the transaction a batch began, which this stub never has.
func (r errorBatchResults) Tx() pgx.Tx { return nil } //nolint:ireturn // pgx exposes the interface, not a concrete type

func (r errorBatchResults) Close() error {
	return r.err
}

// Scan implements pgx.Row.
func (r errorRow) Scan(...any) error {
	return r.err
}
