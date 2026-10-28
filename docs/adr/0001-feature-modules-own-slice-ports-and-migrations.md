---
adr: 1
status: accepted
date: 2026-10-26
project: identity
---

# Optional features are modules: their own slice, ports and migrations

## Context

`identity` is growing past its core (user, auth, pat, tenancy, serviceaccount). Candidates
from the Better Auth comparison: customer-level organizations (members, invitations, teams,
per-org roles), an OAuth/OIDC relying party, magic link and email OTP. Two questions are open.

**Where organizations live.** `tenancy` models pools and applications: operator-created,
few and long-lived, answering which credentials a user has and which app they may enter. An
organization is created by end users at runtime, a user belongs to many, with a role in each.
Folding that into `tenancy` would give `Application` and `Membership` a second meaning.

**How optional features ship their schema.** All schema is one embedded FS
(`migrations/`) applied by `migrate.Up` into one version table (`identity_schema_version`).
A consumer that never uses organizations still gets their tables, and a new feature must be
numbered into the same sequence. `migrate` already runs through `pgkit` with a
`Config{FS, TableName}`, so a second table and FS cost almost nothing.

Constraints already in force: slices do not import each other (`internal/archtest`), schema
is forward-only goose through sqlc, and changes are additive.

## Options considered

- **A. Extend `tenancy`** — fewest new packages, but one concept carries two meanings and
  every consumer inherits organization tables and rules.
- **B. A sibling slice per feature, in this module, with its own ports, adapter and
  migrations** — same shape as `pat/` and `serviceaccount/`. Unused features cost a package
  and no tables.
- **C. A Go module (or repo) per feature** — strongest isolation of dependencies, but
  versioning and release overhead per feature before any feature has a heavy dependency.
- **D. A generic CRUD database adapter with a code-defined schema, as Better Auth has** —
  portable across stores, but replaces typed ports and sqlc queries with an untyped layer
  for portability nobody here has asked for.

## Decision

Choose **B**, with C available per feature when it brings a heavy dependency. Reject D.

1. A feature is a sibling slice (`org/`, later `auth/oauth` style adapters stay under their
   slice). It declares its own ports and entities, and its adapter lives in `org/postgres`.
   The root package composes it. It imports core packages and `scope`, never another slice.
2. A slice that owns tables ships its own migrations: an embedded FS, a goose version table
   named `identity_<slice>_schema_version`, and a declared list of slices it must run after.
3. `migrate.Up(ctx, db)` is unchanged and applies core only. A consumer opts in with a
   variadic form that takes the slices it uses; the runner applies core first, then the
   slices in dependency order. Each slice keeps its own history.
4. Migrations stay forward-only and additive. A slice's tables may hold foreign keys into
   core tables (`users`, `applications`) and never into another slice's tables; cross-slice
   links are plain ids resolved at the root.
5. `internal/archtest` gets the matching rules: a slice imports core only, and its
   migrations FS is not imported by core.

## Consequences

- A consumer pays only for the features it wires: no tables, no version row.
- Features can be added without renumbering core migrations, and shipped or rolled back
  independently within a major version.
- More version tables to inspect. `migrate.Status` should report all of them, and a slice
  whose prerequisite has not run must fail with a clear error, not a foreign key violation.
- Rolling back a slice does not roll back slices that depend on it; the dependency list
  must be enforced at runtime, not just documented.
- `org/` needs its own design doc (entities, role model, scoping against app-scoped RBAC).
  This ADR decides only where it lives and how it migrates.
- Not decided here: the `accounts` table split for credentials (separate ADR), and whether
  `migrate` becomes its own Go module. Revisit that once a second slice has migrations and
  the consumer-side module graph cost of goose can be measured.
