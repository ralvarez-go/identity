---
status: done
project: identity
date: 2026-07-13
related: []
---

# SQL Schema Review (2026-07-13)

Review of `migrations/001`–`011` and the sqlc query files against the
`sql-architect` skill's standards (UUID v7 PKs, soft-delete via partial
indexes, FK-column indexing, cursor pagination, EXPLAIN-driven indexing).
Findings and their disposition below.

## Fixed

1. **`users.email` unique constraint blocked email reuse after soft-delete**
   (`migrations/012_scope_users_email_unique_to_active.sql`). The original
   column-level `UNIQUE(email)` was global, so a soft-deleted user's address
   was reserved forever — a new signup could never reuse it. Replaced with a
   partial unique index (`WHERE deleted_at IS NULL`), matching the pattern
   `roles.code` already used. This also made the pre-existing
   `users_email_idx` partial index redundant, so it was dropped in the same
   migration.

2. **Unindexed FK columns** (`migrations/013_index_missing_fk_columns.sql`).
   Four FK columns added in `008_add_missing_user_fkeys.sql` had never had a
   covering index: `user_roles.granted_by`, `refresh_tokens.rotated_from_id`,
   `one_time_tokens.user_id`, `roles.deleted_by`. Added one index per column.

3. **`role_permissions.permission_id` had no leading index**
   (`migrations/014_index_role_permissions_permission_id.sql`). The table's
   PK `(role_id, permission_id)` only serves `WHERE role_id = ?`; a reverse
   lookup ("which roles grant permission X") forced a seq scan. Added
   `role_permissions_permission_id_idx`.

4. **`ListUsers` used `OFFSET` pagination.** Rewritten to keyset/cursor
   pagination on `(created_at, id)`. This was a real interface change, not
   just a query rewrite — see `user.Cursor` (`user/user.go`), the updated
   `ListUsers`/`List` signatures in `user/store.go` and `user/service.go`,
   and `app.ListUsers`. Trade-off accepted knowingly: admin "jump to page N"
   navigation is gone (cursor pagination only supports next-page); `CountUsers`
   still works for a total-count display. If an admin UI ever needs
   back-navigation too, that requires a second, reversed query variant — not
   implemented yet since nothing consumes it.

## Reviewed, left as-is

- **`webauthn_credentials.transports` stored as comma-separated text**, not
  `text[]`. Intentional per the comment in `auth/postgres/store.go`
  (`joinTransports`/`splitTransports`): the value set is small, fixed, and
  comma-free (`usb`, `nfc`, `ble`, `internal`, `hybrid`), so a real array
  column buys nothing beyond what's already there.

- **FKs from `migrations/002` (`user_roles.role_id`, `role_permissions.role_id`
  / `permission_id`, `refresh_tokens.rotated_from_id`) default to `NO ACTION`**
  instead of the explicit `ON DELETE RESTRICT` used for every FK added in
  `migrations/008`. Functionally these are equivalent here (this schema uses
  no deferred constraints) — `NO ACTION` already blocks a stray `DELETE`
  today. The gap is purely stylistic (008's intent is explicit in the SQL,
  002's isn't); left alone as low-value churn.

## Why this matters

The `ON DELETE RESTRICT`/`NO ACTION` FKs across this schema exist as a
guardrail against a *buggy migration or ad-hoc admin query* issuing a literal
`DELETE` against a referenced row (e.g. `roles`, `permissions`,
`refresh_tokens`) while dependent rows still point at it — not something
exercised by normal soft-delete/revoke application code, which never issues
hard deletes.
