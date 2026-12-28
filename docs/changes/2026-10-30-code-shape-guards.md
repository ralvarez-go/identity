---
status: done
project: identity
date: 2026-10-30
related: [changes/2026-10-30-code-shape-audit.md, changes/2026-10-30-tenant-integrity-guards.md, adr/0010-tenant-layer-implementation-decisions.md]
---

# Migration 053: the pool and application codes have a shape

## Why

Migration 052 gave `tenants.code` a `CHECK` because it seeds every row, and left `user_pools.code` and `applications.code`
out: their rows predate the Go validation, and a deleted application's code is the tombstone `code:id`. The rule was that a
constraint on data a deployment already holds waits for a read-only audit of that data to come back empty
([ADR 0010](../adr/0010-tenant-layer-implementation-decisions.md), decision 6). The audit came back empty on every
deployment that has the pools model (`identity-postgres` 6 live pools, `identity-dev` 2, an app database container 1,
the app's dev container 1, all at schema version 26), so the owner approved the migration on 2026-10-30.
## What changed

- **`user_pools_code_shape`**: 1-63 characters of `a-z`, `0-9` and `-`, with no leading or trailing `-` — the
  `org.codePattern` the use cases enforce (the exact expression is in the migration). A deleted pool keeps its code
  unchanged, so it needs no branch.
- **`applications_code_shape`**: the same shape over the code with the tombstone stripped by the row's own id
  (`regexp_replace(code, ':' || id::text || '$', '')`) when `deleted_at IS NOT NULL` — exactly the expression the audit
  uses, so a deleted application may not smuggle a bad code in behind its tombstone. `DeleteApplication` writes
  `deleted_at` and the tombstoned code in one `UPDATE`, so the pair is always consistent when the `CHECK` sees it.
- A deployment that still holds a code of another shape **fails the migration** with `23514` instead of carrying a
  constraint its data does not meet: run `identity audit code-shape`, rename what it lists, and apply this afterwards. A
  test proves both halves (it refuses over a bad code; on clean data it holds the shape and rolls back).
- The audit is now a **pre-053** check, and its test stops at 052 to have bad rows to list: once this migration is
  applied the database refuses them, so an empty result becomes the norm.

## Not done

Nothing is renamed automatically: the library does not rewrite data to fit a constraint, which is why the audit ran first.

## Impact and migration

Migration 053 must be applied in order; it takes an `ACCESS EXCLUSIVE` lock on `user_pools` and `applications` while it
validates (seconds on the deployments measured). Additive for callers: no public API changes and no store change — a code
that the Go side already refuses can no longer be written by SQL or by an older binary.

## Verified

| Claim | Command |
|---|---|
| The migration refuses a bad code, holds the shape on clean data, leaves the tombstone alone and rolls back | `go test ./migrate/ -run CodeShapeMigration` |
| The audit still lists a bad code at 052, and the module's suite accepts the new constraint | `go test ./migrate/ -run Audit`, `go test -p 1 ./...` |
