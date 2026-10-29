---
status: done
project: identity
date: 2026-10-28
related: [designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md]
---

# The audit trail is per pool

## Why

Threat model F3: `audit_events` had no pool, so any reader of `ListAudit` saw every tenant's events, including the
addresses a failed login tried.

## What changed

- Migration `031_audit_events_pool.sql`: nullable `pool_id` with no foreign key (an event outlives its pool, and a
  `NULL` row is a platform event), backfilled from the actor's user, else the default pool, and an index
  `(pool_id, occurred_at DESC, id DESC)`.
- `InsertAuditEvent` stores `scope.Pool(ctx)`; `ListAuditEvents` filters on it. `PruneAuditEvents` is unchanged and
  prunes across pools (a platform job).
- The `auth` sqlc section lists `031`.

## Decision left open

Whether tenant admins read audit through identity. This change makes the safe default (a pool reads its own events);
a platform-wide reader would be a separate, explicitly cross-pool method and is not added.

## Tests

`TestAudit_ListsOnlyTheContextsPool` (Postgres); the existing audit cases pass unchanged.
