---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-quota-guard.md, changes/2026-10-30-tenant-quotas.md]
---

# Stored tenant counters are rejected

## Why

ADR 0009 left open an optional optimisation: store `pool_count` and `application_count` on `tenants` instead of counting
live rows when a quota is checked. The owner decided on 2026-10-30 not to do it.

## What changed

Nothing in code. The item (c-bis) leaves the backlog as rejected.

## Reasoning

- The quota already counts under the tenant row lock, in the use case and in the `BEFORE INSERT` triggers of migration
  050, so the count is exact for every writer.
- A stored counter is a second invariant that can drift from the rows (a delete, a restore, a direct SQL write), and it
  would need a backfill, a guard that lets only the trigger write it (`pg_trigger_depth() > 0`) and a migration.
- Reopen it only if a measurement shows the count is slow; the shape then is the one above.

## Impact and migration

None. Migration 053 stays free.

## Verified

| Claim | Command |
|---|---|
| Docs are consistent | `python3 -I .claude/skills/docs-architect/scripts/docs_lint.py docs` |
