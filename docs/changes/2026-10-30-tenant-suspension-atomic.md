---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-lifecycle.md, changes/2026-10-30-pool-suspension.md]
---

# A tenant suspension and resume are one statement

## Why

`SuspendTenant` and `ResumeTenant` closed or lifted the pools of a tenant one by one, each through
`SuspendPool`/`ResumePool` and its own transaction. A failure in the middle left the pools it had reached changed and the
rest not — the doc answered "run it again", which is a poor answer for an operation whose purpose is to cut a tenant off
or let it back in. It was also N transactions for something the database can do in one.

## What changed

- **`org.TenantPoolSuspender`** and **`org.TenantPoolResumer`** (optional, one method each):
  `SuspendPoolsByTenant(ctx, tenantID, reason)` and `ResumePoolsByTenant(ctx, tenantID)`, both returning the ids they
  reached.
- **Postgres**: `suspend_pools_by_tenant.sql` and `resume_pools_by_tenant.sql` are one `UPDATE … WHERE tenant_id = …
  AND deleted_at IS NULL RETURNING id` each, with the same rules as the per-pool pair (suspending again replaces the
  reason and keeps the first time; resuming clears both).
- **Memory**: the same rules under one lock for the whole tenant.
- **`Service.SuspendTenant`/`ResumeTenant`** use them when the repository has them: the change commits as a whole, and
  then the service audits `pool.suspend`/`pool.resume` and revokes the credentials of each returned pool (the half of
  `SuspendPool` extracted into `afterPoolSuspended`). Without the capability the per-pool path stays, unchanged.
- The tenant-level `tenant.suspend`/`tenant.resume` events and their two pools are unchanged.

## Impact and migration

Additive: two optional interfaces, no migration, no change to `PoolSuspender` or to the audit shape. A repository that
does not implement them keeps the old behavior.

## Verified

| Claim | Command |
|---|---|
| Suspend uses one store call when the repository has it, and the per-pool path otherwise | `go test ./org/ -run TestSuspendTenant_` |
| Resume does the same | `go test ./org/ -run TestResumeTenant_` |
| The bulk paths still audit every pool and the tenant | `go test ./org/ -run theBulkPath` |
| Both adapters suspend every live pool, keep the first time, and lift it in one call | `go test ./org/postgres/ ./org/memory/ -run 'TestStore_Conformance/TenantPoolsSuspension'` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
