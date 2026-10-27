// Package testhelper starts throwaway Postgres containers and transactions
// for the module's integration tests. It is not part of the public API.
package testhelper

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver used by StartRawPostgres

	"github.com/ralvarezdev/pgkit/pgtest"

	"github.com/ralvarezdev/identity/v2/migrate"
)

const (
	// DBStartupTimeout is the maximum time to wait for the test container to
	// become ready and migrations to apply.
	DBStartupTimeout = 30 * time.Second
	// DBOperationTimeout is the maximum time to wait for database operations (truncate, acquire).
	DBOperationTimeout = 5 * time.Second
)

// containerConfig describes the throwaway Postgres container. migrateFn is
// applied to the container DSN after startup, or nil to leave it unmigrated.
func containerConfig(migrateFn func(ctx context.Context, dsn string) error) pgtest.Config {
	return pgtest.Config{
		Image:          "postgres:18-alpine",
		Database:       "identity_test",
		User:           "testuser",
		Password:       "testpass",
		StartupTimeout: DBStartupTimeout,
		Migrate:        migrateFn,
	}
}

// StartPostgres launches an ephemeral Postgres container, applies identity's
// migrations against it, and returns a connection pool plus a teardown func.
//
// Call this once from a package's TestMain rather than per-test: the
// container is shared across that package's tests, with BeginTx giving each
// test its own rolled-back transaction for isolation.
func StartPostgres() (*pgxpool.Pool, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), DBStartupTimeout)
	defer cancel()

	dsn, stop, err := pgtest.Start(ctx, containerConfig(applyMigrations))
	if err != nil {
		return nil, nil, fmt.Errorf("testhelper: %w", err)
	}

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		_ = stop(context.Background())
		return nil, nil, fmt.Errorf("testhelper: create pool: %w", err)
	}

	cleanup := func() {
		pool.Close()
		_ = stop(context.Background())
	}

	return pool, cleanup, nil
}

// StartRawPostgres launches an ephemeral Postgres container without applying
// identity's migrations, and returns a database/sql handle plus a teardown
// func. Use this instead of StartPostgres when the test itself needs to
// drive migration state (e.g. testing the migrate package's Up/Down/Version
// behavior against an unmigrated database).
func StartRawPostgres() (*sql.DB, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), DBStartupTimeout)
	defer cancel()

	dsn, stop, err := pgtest.Start(ctx, containerConfig(nil))
	if err != nil {
		return nil, nil, fmt.Errorf("testhelper: %w", err)
	}

	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		_ = stop(context.Background())
		return nil, nil, fmt.Errorf("testhelper: open sql.DB: %w", err)
	}

	cleanup := func() {
		_ = sqlDB.Close()
		_ = stop(context.Background())
	}

	return sqlDB, cleanup, nil
}

func applyMigrations(ctx context.Context, dsn string) error {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open sql.DB: %w", err)
	}
	defer sqlDB.Close()

	if err := migrate.Up(ctx, sqlDB); err != nil {
		return fmt.Errorf("apply identity migrations: %w", err)
	}
	return nil
}

// BeginTx starts a transaction on pool and registers a rollback in
// t.Cleanup. Run each test's queries against the returned Tx instead of the
// pool directly: because nothing is ever committed, concurrently running
// t.Parallel() tests never see each other's fixtures, even though they share
// one database. This replaces truncate-then-insert fixture resets, which
// are unsafe once more than one test touches the same tables in parallel.
func BeginTx(t *testing.T, pool *pgxpool.Pool) pgx.Tx { //nolint:ireturn // pgx exposes no concrete Tx type
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), DBOperationTimeout)
	defer cancel()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin transaction: %v", err)
	}

	t.Cleanup(func() {
		_ = tx.Rollback(context.Background())
	})

	return tx
}

// GetConnection returns a single connection from the pool
func GetConnection(t *testing.T, pool *pgxpool.Pool) *pgx.Conn {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), DBOperationTimeout)
	defer cancel()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("failed to acquire connection: %v", err)
	}

	t.Cleanup(func() {
		conn.Release()
	})

	return conn.Conn()
}
