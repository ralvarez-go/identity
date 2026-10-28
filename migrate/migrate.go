// Package migrate applies identity's database schema with a single call.
//
// It owns a dedicated goose version table (identity_schema_version) for the core
// schema and one more per optional slice (identity_<slice>_schema_version), so
// the consuming application's own migration history stays completely
// independent of identity's — no shared sequence, no renumbering, no copied SQL
// files.
//
// Optional features ship their schema as a Slice: an embedded FS and the list of
// slices it runs after (ADR 0001). A consumer opts in by passing the slices it
// uses; core always runs first, then the slices in dependency order.
//
// Ordering: identity creates the users table that application tables may
// reference via foreign keys, so call Up before applying the application's own
// migrations.
//
// Typical use:
//
//	db, _ := sql.Open("pgx", dsn)
//	if err := migrate.Up(ctx, db); err != nil { ... } // core only
//	org := migrate.Slice{Name: "org", FS: orgmigrations.FS}
//	if err := migrate.Up(ctx, db, org); err != nil { ... } // core + org
//	// ... then run the application's own migrations
package migrate

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"

	pgmigrate "github.com/ralvarezdev/pgkit/migrate"

	"github.com/ralvarezdev/identity/v2/migrations"
)

const (
	// Dialect is the database dialect identity's migrations target.
	Dialect = database.DialectPostgres

	// TableName is the dedicated goose version table the core schema records
	// its history in, kept separate from the consumer's own migration table.
	// A slice uses identity_<name>_schema_version; see Slice.TableName.
	TableName = "identity_schema_version"
)

// core is the slice-shaped view of the core schema: every migration in
// migrations/FS, recorded in TableName.
var core = Slice{FS: migrations.FS, Name: CoreSlice}

// SegmentStatus is the applied/pending state of one segment of identity's
// schema: the core schema or one slice.
type SegmentStatus struct {
	// Name is CoreSlice for the core schema, otherwise the slice's name.
	Name string
	// TableName is the goose version table the segment records its history in.
	TableName string
	// Migrations is the applied/pending state of each of its migrations, in
	// order.
	Migrations []*goose.MigrationStatus
	// Version is the highest applied migration, 0 when the segment has never
	// been applied.
	Version int64
}

// NewProvider builds a goose Provider bound to identity's core migrations and
// dedicated version table. Use it directly when you want to orchestrate
// migrations yourself (custom ordering, telemetry, a shared transaction);
// otherwise prefer Up. A slice's provider is NewProvider over its own files and
// table name, which Slice.TableName gives.
func NewProvider(db *sql.DB) (*goose.Provider, error) {
	return pgmigrate.NewProvider(db, core.config())
}

// Up applies pending core migrations and then those of the given slices, in
// dependency order. It is idempotent and safe to call on every boot.
//
// With no slices it applies the core schema only, which is all a consumer that
// uses none of the optional features needs. A slice is applied after every slice
// its After names; a prerequisite that was not passed fails with ErrMissingSlice
// before anything runs.
func Up(ctx context.Context, db *sql.DB, slices ...Slice) error {
	ordered, err := orderSlices(slices)
	if err != nil {
		return err
	}
	if err := pgmigrate.Up(ctx, db, core.config()); err != nil {
		return fmt.Errorf("migrate: core: %w", err)
	}
	for _, s := range ordered {
		if err := pgmigrate.Up(ctx, db, s.config()); err != nil {
			return fmt.Errorf("migrate: slice %q: %w", s.Name, err)
		}
	}

	return nil
}

// Down rolls back the most recently applied core migration. Slices are
// forward-only (ADR 0001): rolling one back means goose against its own version
// table, which the slice's FS and Slice.TableName name.
func Down(ctx context.Context, db *sql.DB) error {
	return pgmigrate.Down(ctx, db, core.config())
}

// Version returns the current applied core schema version (0 if none).
func Version(ctx context.Context, db *sql.DB) (int64, error) {
	return pgmigrate.Version(ctx, db, core.config())
}

// Status reports the applied/pending state of the core schema and of every
// given slice, core first and then the slices in dependency order. It validates
// the slices exactly like Up. As with goose, reading the status of a segment
// that has never been applied creates its empty version table.
func Status(ctx context.Context, db *sql.DB, slices ...Slice) ([]SegmentStatus, error) {
	ordered, err := orderSlices(slices)
	if err != nil {
		return nil, err
	}
	segments := make([]Slice, 0, len(ordered)+1)
	segments = append(segments, core)
	segments = append(segments, ordered...)

	out := make([]SegmentStatus, 0, len(segments))
	for _, s := range segments {
		st, err := segmentStatus(ctx, db, s)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}

	return out, nil
}

// segmentStatus reads one segment's migration state.
func segmentStatus(ctx context.Context, db *sql.DB, s Slice) (SegmentStatus, error) {
	p, err := pgmigrate.NewProvider(db, s.config())
	if err != nil {
		return SegmentStatus{}, fmt.Errorf("migrate: status %q: %w", s.Name, err)
	}
	states, err := p.Status(ctx)
	if err != nil {
		return SegmentStatus{}, fmt.Errorf("migrate: status %q: %w", s.Name, err)
	}

	return SegmentStatus{
		Migrations: states,
		Name:       s.Name,
		TableName:  s.TableName(),
		Version:    appliedVersion(states),
	}, nil
}

// appliedVersion is the highest version among the applied migrations, or 0.
func appliedVersion(states []*goose.MigrationStatus) int64 {
	var version int64
	for _, m := range states {
		if m.State == goose.StateApplied && m.Source.Version > version {
			version = m.Source.Version
		}
	}

	return version
}
