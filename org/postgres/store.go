// Package postgres implements org.Repository backed by PostgreSQL. SQL runs
// through the sqlc-generated code in db/; this file translates between the
// generated types and the domain types.
package postgres

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/org"
	tdb "github.com/ralvarezdev/identity/v2/org/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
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

// withinTx runs fn in a transaction of its own, or in the caller's when the store was built over
// one (the conformance harness, which has no transactor).
func (s *Store) withinTx(ctx context.Context, fn func(context.Context) error) error {
	if s.transactor == nil {
		return fn(ctx)
	}

	return s.transactor.WithinTx(ctx, fn)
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
