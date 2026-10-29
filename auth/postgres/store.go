// Package postgres implements all Postgres-backed auth store ports in a single
// Store type: AccessTokenStore, RefreshTokenStore, OTTStore, BackupCodeStore,
// RoleStore, UserRoleStore, PermissionStore, and CredentialStore.
//
// A single *Store value satisfies all eight interfaces; wire it once in main
// and pass the same pointer wherever each interface is required (spec §7).
// SQL is executed via sqlc-generated code in the db/ subdirectory.
package postgres

import (
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/v2/scope"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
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

// NewStore constructs a Store. pool must be configured with the identity_svc
// Postgres role that has grants on all identity tables (spec §8).
func NewStore(pool *pgxpool.Pool, opts ...Option) *Store {
	s := &Store{pool: pool}
	for _, opt := range opts {
		opt(s)
	}
	s.q = adb.New(pgkit.NewContextDB(pool, s.settings...))

	return s
}
