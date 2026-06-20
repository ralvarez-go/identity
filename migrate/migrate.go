// Package migrate applies identity's database schema with a single call.
//
// It owns a dedicated goose version table (identity_schema_version) so the
// consuming application's own migration history stays completely independent of
// identity's — no shared sequence, no renumbering, no copied SQL files.
//
// Ordering: identity creates the users table that application tables may
// reference via foreign keys, so call Up before applying the application's own
// migrations.
//
// Typical use:
//
//	db, _ := sql.Open("pgx", dsn)
//	if err := migrate.Up(ctx, db); err != nil { ... }
//	// ... then run the application's own migrations
package migrate

import (
	"context"
	"database/sql"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"

	"github.com/ralvarezdev/identity/migrations"
)

// Dialect is the database dialect identity's migrations target.
const Dialect = database.DialectPostgres

// TableName is the dedicated goose version table identity records its schema
// history in, kept separate from the consumer's own migration table.
const TableName = "identity_schema_version"

// NewProvider builds a goose Provider bound to identity's embedded migrations
// and dedicated version table. Use it directly when you want to orchestrate
// migrations yourself (custom ordering, telemetry, a shared transaction);
// otherwise prefer Up.
func NewProvider(db *sql.DB) (*goose.Provider, error) {
	return goose.NewProvider(Dialect, db, migrations.FS, goose.WithTableName(TableName))
}

// Up applies all pending identity migrations. It is idempotent and safe to call
// on every boot.
func Up(ctx context.Context, db *sql.DB) error {
	p, err := NewProvider(db)
	if err != nil {
		return err
	}
	_, err = p.Up(ctx)
	return err
}

// Down rolls back the most recently applied identity migration.
func Down(ctx context.Context, db *sql.DB) error {
	p, err := NewProvider(db)
	if err != nil {
		return err
	}
	_, err = p.Down(ctx)
	return err
}

// Version returns the current applied identity schema version (0 if none).
func Version(ctx context.Context, db *sql.DB) (int64, error) {
	p, err := NewProvider(db)
	if err != nil {
		return 0, err
	}
	return p.GetDBVersion(ctx)
}

// Status returns the applied/pending state of each identity migration.
func Status(ctx context.Context, db *sql.DB) ([]*goose.MigrationStatus, error) {
	p, err := NewProvider(db)
	if err != nil {
		return nil, err
	}
	return p.Status(ctx)
}
