---
status: done
project: identity
date: 2026-10-28
related: [designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md]
---

# Append-only audit trail for the application role

## Why

The audit trail is only evidence if the process that writes it cannot rewrite it. With one database role holding every
grant, injected SQL or a bug could `UPDATE` or `DELETE` history.

## What changed

`migrations/roles` (package `roles`, embedded `audit_append_only.sql`). `AuditAppendOnly(appRole, platformRole)`
returns the SQL, with the role names quoted as identifiers:
the application role keeps `SELECT` and `INSERT` on `audit_events` and loses `UPDATE`, `DELETE` and `TRUNCATE`; the
platform role gets all four, for `PruneAudit`. It is not applied by `identity/migrate`: the role names belong to the
deployment, so the caller runs the rendered SQL with its own grants tooling.

## Consequence for pruning

A deployment that applies it must run `PruneAudit` with a connection of the platform role; with the application role
it fails with a permission error.

## Tests

`TestAudit_AppendOnlyRoleCannotRewriteHistory` creates two `NOLOGIN` roles in the test transaction, applies the SQL
and checks, under `SET LOCAL ROLE`, that the application role can read and insert but not update or delete, and the
platform role can delete.
