---
status: done
project: identity
date: 2026-10-28
related: [backlog/identity.md, adr/0001-feature-modules-own-slice-ports-and-migrations.md]
---

# sqlc configs see only their slice's tables

## Why

Every `sqlc.yaml` section pointed `schema:` at `migrations/`, the whole schema. Each generated `db`
package therefore carried a model for all 21 tables (`pat/postgres/db` had `User`, `TrustedDevice`,
`Application`…), and a query could join another slice's table without anything noticing. The slice rule
was enforced in Go by `internal/archtest` but not at the SQL boundary.

## What changed

Each section now lists the migration files its queries need, in migration order:

- `pat`: `015_create_personal_access_tokens.sql` only.
- `serviceaccount`: `024_create_service_accounts.sql` only.
- `tenancy`: `users` + its three tables (`001`, `021`, `022`).
- `auth`: its tables, plus `users` because five queries join it (`001`, `002`, `003`, `005`, `007`,
  `016`, `017`, `019`, `020`, `021`, `023`, `027`, `029`).
- `user`: unchanged (see below).

Generated models per package: `pat` and `serviceaccount` 21 → **1**, `tenancy` → **4**, `auth` → **17**.
No query file changed, no migration moved, no database behaviour changed.

Two findings that shaped the lists: sqlc does **not** validate the target of a `REFERENCES` (so `pat`
and `serviceaccount` need no `users` file), and index-only or DML-only migrations can be skipped.

`task sqlc:check` (`sqlc diff`) is now part of `task check`, so the committed generated code cannot drift
from the queries and the lists.

## Tests

`sqlc diff` clean; `go build ./...` and the store conformance suites pass. The auth conformance case for
the legacy backup-code count was counting a pool-wide quantity while another test commits two legacy
codes in the default pool; it now creates its own pool (`Harness.NewUserInPool`), which also keeps the
count honest in the in-memory adapter.

## Not included

`user` stays on the full schema: `002_create_auth_tables.sql` creates `user_roles` next to the auth
tables, and `003_add_enums.sql` changes both `users.status` and `one_time_tokens.kind`, so a subset
needs either the RBAC count moved to `auth` or a per-slice schema snapshot (`schema/user.sql`) with a
drift check.
