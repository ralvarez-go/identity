---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, guides/privilege-model.md, changes/2026-10-30-platform-and-audit-guards.md, changes/2026-10-30-tenant-ceiling-guard.md]
---

# Migration 052: a deletion is final, the tenant code has a shape, an application stays in its tenant

## Why

Migration 051 closed the columns that still trusted the caller. Three holes remained, all of them about a row the model
already says is final:

- **A deleted row could be revived by SQL.** Every table soft-deletes and every uniqueness index counts live rows only,
  so `UPDATE … SET deleted_at = NULL` silently brought back a pool whose code another pool may now own, a tenant whose
  pools had been deleted with it, or an application whose code was tombstoned with `:id` at delete time. The library has
  no restore use case, and a revived row no longer matches what its deletion meant.
- **The tenant code had no shape in the database.** `ValidateTenantCode` allows 1-55 characters of `a-z`, `0-9` and `-`
  in Go, so that `<code>-default` fits the 63 a pool code allows, but a direct `INSERT` could store anything. A 60-char
  code made a 68-char pool code — valid in the `user_pools` table, invalid for every caller that expects a code.
- **An application could be moved across tenants.** `applications.pool_id` is the application's tenant (`tenant →
  pool → application`); `RepointApplication` refused a move in multi-pool mode and the 051 guard covered `is_root`, but
  a single-pool instance, or a direct `UPDATE`, could move an application — its audience and every credential minted for
  it — into another tenant's pool.

## What changed

- **`refuse_resurrection`** (`BEFORE UPDATE OF deleted_at` on `user_pools`, `tenants` and `applications`): a
  `deleted_at` that goes from non-NULL back to NULL is refused with `23514` (check violation) **to every role**, the
  platform included. The platform repairs by creating a new row; it does not revive history. Other writes to a deleted
  row are untouched, and so is the delete path itself (`NULL → now()`).
- **`tenants_code_shape`**: a `CHECK` with the Go rule — 1-55 characters of `a-z`, `0-9` and `-`, no leading or
  trailing hyphen — which leaves room for the derived pool and console codes. Tenants only exist since 048 and the API
  created every one of them, so there are
  no historical rows to fix; a direct write that left one out of shape is named by a pre-check that lists the offending
  codes instead of failing on the constraint's generic message. The pool and application codes are **not** checked: they
  predate `ValidateTenantCode`'s shape, a deployment may hold codes from another rule, and a deleted application's code
  is the tombstone `code:id`, which no shape accepts. Auditing their data is a separate step (backlog).
- **`applications_pool_tenant`** (`BEFORE UPDATE OF pool_id`): the target pool's tenant must be the current pool's. A
  move inside the tenant still works, which is what a single-pool deployment's `RepointApplication` does; an unknown
  target pool falls through to the foreign key, which reports it as before. The store maps SQLSTATE `IDT01` to the new
  `org.ErrCrossTenantRepoint`, and the in-memory store answers the same sentinel, so the conformance suite holds both
  adapters to it. Under row-level security the `applications` policy already refused the move (`WITH CHECK` on the new
  pool); the trigger covers the platform connection and a direct write.

## Impact and migration

No data migration. A deployment that revived deleted rows by SQL, or moved an application to another tenant's pool,
now fails; create a new row or a new application instead. `RepointApplication` in single-pool mode answers
`ErrCrossTenantRepoint` for a foreign tenant and still moves an application inside its tenant. A tenant whose code is
outside the shape stops the migration with its code in the message; rename it (through the platform, as 049 requires)
and re-run.

The consequence of the missing pool/application check is stated: their codes are validated by the Go entry points
(`validate`) and were before 052, but the database does not enforce the shape yet.

## Verified

| Claim | Command |
|---|---|
| A deleted pool, tenant or application cannot be restored, to any role | `go test ./org/postgres/ -run TestRows_aDeletionIsFinal` |
| The tenant code shape holds at the database and a valid code passes | `go test ./org/postgres/ -run TestTenantCodes_theShapeHoldsAtTheDatabase` |
| A cross-tenant repoint is `ErrCrossTenantRepoint` in both adapters, and `IDT01` in SQL | `go test ./org/postgres/ -run TestApplications_thePoolMoveStaysInsideTheTenant`; `go test ./org/memory/ -run TestStore_Conformance/CrossTenantRepoint` |
| The migration creates four triggers and the constraint and the rollback removes them | `go test ./migrate/ -run TestTenantIntegrityGuardsMigration` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
