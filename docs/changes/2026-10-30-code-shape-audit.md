---
status: done
project: identity
date: 2026-10-30
related: [changes/2026-10-30-tenant-integrity-guards.md, adr/0009-tenants-above-pools.md]
---

# An audit of the shape of pool and application codes

## Why

Migration 052 put a `CHECK` on `tenants.code` only. Pool and application codes predate the Go validation, a deployment
may hold codes from another rule, and a deleted application's code is the tombstone `code:id`, so a `CHECK` written
without looking could fail a migration on real data. The owner approved the audit first (2026-10-30).

## What changed

- **`migrate/audit/code_shape.sql`**, a read-only query for the platform role: it lists every pool and application whose
  code is not 1-63 characters of `a-z`, `0-9` and `-` without a leading or trailing `-`, with its id and whether it is
  deleted. A deleted application's `:<id>` suffix is stripped before the check; a deleted pool keeps its code unchanged.
  Migration 053 later added the `CHECK` ([change](2026-10-30-code-shape-guards.md)); the query stays as the pre-upgrade
  check.
- A test runs it over a fully migrated database with good codes, bad codes and both kinds of tombstone.

## Not done

Nothing: migration 053 added the `CHECK` on `user_pools.code` and `applications.code` once the audit came back empty (owner's
approval, 2026-10-30, [change](2026-10-30-code-shape-guards.md)). This query is now the pre-upgrade check, and its test stops
at 052 so it has rows to find.

## Measured

2026-10-30, on every deployment of the identity schema that has the pools model:

| Deployment | Live pools / applications | Rows |
|---|---|---|
| `identity-postgres` (home lab, `identity` DB) | 6 / 6 | 0 |
| `identity-dev-identity-postgres-1` (dev, `identity` DB) | 2 / 3 | 0 |
| an app database container (the app DB) | 1 / 1 | 0 |
| the app's dev database container (the app DB) | 1 / 1 | 0 |

another app database container (the app DB) has no `user_pools` at all (its identity schema stops at version 20), and `notifier-postgres`
carries no identity schema, so neither applies. Every deployment is at identity schema version 26, `tenants` does not exist yet,
and the codes that exist are of the shape the Go side requires.

## Impact and migration

None: no code path calls the query and no migration changes.

## Verified

| Claim | Command |
|---|---|
| The audit lists the bad live codes and the bad deleted code, and ignores a well-formed tombstone | `go test ./migrate/ -run CodeShapeAudit` |
