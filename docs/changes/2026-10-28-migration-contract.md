---
status: done
project: identity
date: 2026-10-28
related: [adr/0001-feature-modules-own-slice-ports-and-migrations.md, backlog/identity.md]
---

# Optional slices own their schema; `migrate` applies them

## Why

ADR 0001 decided that a feature is a sibling slice with its own ports, adapter and migrations, but
only the first half existed: every table, optional or not, is a numbered file in `migrations/`,
applied into one `identity_schema_version`. A consumer that never uses a feature still gets its
tables, and a new feature has to take the next number in a sequence shared with the core.

## What changed

- `migrate.Slice{Name, FS, After}`: a slice's embedded goose files, its name, and the slices it must
  run after. The version table is derived from the name — `identity_<name>_schema_version` — and
  `Slice.TableName` returns it. `CoreSlice` (`"core"`) names the core schema in `After`; core always
  runs first, so naming it is allowed and redundant.
- `migrate.Up(ctx, db, slices ...Slice)`: validates the list (name shape, nil FS, duplicates,
  every prerequisite present, no cycles), orders it deterministically with a stable topological
  sort, applies the **core** schema and then each slice. `Up(ctx, db)` is unchanged in meaning:
  core only. Validation happens before the first migration runs, so a list that names a
  prerequisite it did not pass fails with `ErrMissingSlice` and leaves the database untouched
  instead of reaching a foreign key violation halfway through. `ErrSliceInvalid` and
  `ErrSliceCycle` cover the rest.
- `migrate.Status(ctx, db, slices ...Slice) ([]SegmentStatus, error)`: the report has one segment
  per schema area, core first and then the slices in dependency order, each with its name, version
  table, highest applied version and per-migration state. **Breaking:** it used to return
  `[]*goose.MigrationStatus` of the core alone; nothing outside the module called it.
- `Down` and `Version` stay core-only. Slices are forward-only (ADR 0001); undoing one is goose
  against its own FS and version table.
- `internal/archtest` gains the two matching rules: a `migrations` package (core's or a slice's) is
  a leaf and imports nothing from the module, and a slice may not import the core `migrations`.
  The module root still cannot import a slice's migrations, so a slice's schema is wired by the
  consumer that opts in.

## Impact and migration

Additive for every existing consumer: `Up(ctx, db)`, `Down` and `Version` keep their signatures
and meaning, and no table moves — the tables of `pat`, `tenancy`, `serviceaccount` and the rest are
already in `identity_schema_version` and stay there. Moving them to per-slice histories would
re-run their SQL against existing databases, so the split starts with the first new slice that owns
tables (`org/`), which is the reason the mechanism exists.

A consumer that opts into a slice builds the `migrate.Slice` from that slice's own `migrations`
package — the package holds only the embedded SQL, so it imports nothing from the module —
and passes it: `migrate.Up(ctx, db, migrate.Slice{Name: "org", FS: orgmigrations.FS})`. `After`
lists its prerequisites. `Status` is the only breaking call, and only for code that inspected the
core's migration list directly.
