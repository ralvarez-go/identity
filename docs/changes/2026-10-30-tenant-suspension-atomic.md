---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-lifecycle.md, changes/2026-10-30-pool-suspension.md]
---

# A tenant suspension is one statement

## Why

`SuspendTenant` closed the pools of a tenant one by one, each through `SuspendPool` and its own
transaction. A failure in the middle left the pools it had reached suspended and the rest live — the doc said "the
caller runs it again", which is a poor answer for an operation whose purpose is to cut a tenant off. It was also N
transactions for something the database can do in one.

## What changed

- **`org.TenantPoolSuspender`** (optional, one method): `SuspendPoolsByTenant(ctx, tenantID, reason) ([]string, error)`.
- **Postgres**: `suspend_pools_by_tenant.sql` is one `UPDATE … WHERE tenant_id = … AND deleted_at IS NULL RETURNING id`,
  with the same rule as `SuspendPool` (suspending again replaces the reason and keeps the first time).
- **Memory**: the same rule under one lock for the whole tenant.
- **`Service.SuspendTenant`** uses it when the repository has it: the suspension commits as a whole, and then the
  service audits `pool.suspend` and revokes the credentials of each returned pool (the half of `SuspendPool` extracted
  into `afterPoolSuspended`). Without the capability the per-pool path stays, unchanged.
- The tenant-level `tenant.suspend` event and its two pools are unchanged.

## Impact and migration

Additive: a new optional interface, no migration, no change to `PoolSuspender` or to the audit shape. A repository that
does not implement it keeps the old behavior. `ResumeTenant` still resumes pool by pool — the symmetric change, not done
here.

## Verified

| Claim | Command |
|---|---|
| The service uses one store call when the repository has it, and the per-pool path otherwise | `go test ./org/ -run TestSuspendTenant_` |
| The bulk path still audits every pool and the tenant | `go test ./org/ -run TestSuspendTenant_theBulkPath` |
| Both adapters suspend every live pool and keep the first time | `go test ./org/postgres/ ./org/memory/ -run 'TestStore_Conformance/TenantPoolsSuspend'` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
