---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, designs/2026-10-29-tenants-above-pools.md, changes/2026-10-30-tenant-quotas.md]
---

# The tenant attack rows, in memory and on Postgres

Step (g) of [ADR 0009](../adr/0009-tenants-above-pools.md): the five rows the [design](../designs/2026-10-29-tenants-above-pools.md) lists, run through `identitytest.RunAttackMatrix`, so they run over the in-memory harness and over Postgres with the row-level-security setting on and off.

## The rows

| Row | Where | Expected |
|---|---|---|
| A tenant administrator of A acts on a pool or an application of B by id | `a tenant administrator cannot reach another tenant by id` | `ErrPoolNotFound`, `ErrApplicationNotFound`, and `ErrTenantMismatch` when the pool is scoped with A's tenant |
| Concurrent creations at the quota | `concurrent creations stop at the tenant ceiling` | exactly the room left (3 of 12 attempts on a ceiling of 5) |
| A tenant sets its own quota or uses a platform permission | `a tenant cannot use a platform permission or set its ceiling` | `ErrPlatformOnly` for create, delete, suspend and quota from a tenant context; the catalog classifies `system:tenant:quota` as system-only; the same call from the root tenant is allowed |
| The root tenant is deleted or suspended by a non-operator | `the root tenant is protected and the platform acts in it` | `ErrRootTenantProtected`, and `ErrPlatformOnly` when a tenant tries to suspend it |
| The root tenant counted against a quota | `storetest.TenantQuota` (its row must not mutate the shared root tenant) | exempt: creations past a ceiling of 2 pass |
| A pool is moved to another tenant | `TestTenants_aPoolNeverChangesTenant` (`org/postgres`) | the trigger refuses `tenant_id` for anybody; the in-memory store has no write path that could move one |

## What changed in the code

- **`ErrPlatformOnly` and `requirePlatform`**: creating, deleting, suspending or resuming a tenant, and setting its ceiling, are refused when the context is scoped to a tenant other than the root one. A context with no tenant (the platform role) and the root tenant's context are the two ways in. The check is structural, not a role lookup: `org` has no user store.
- **`Service.GetPool`** refuses a pool whose tenant is not the one on the context (`ErrPoolNotFound`), so a tenant-scoped call cannot read another tenant's pool by id on either adapter, with or without policies. `ScopePool` already refused the mismatch; this closes the plain read.
- The tenant rows create their own tenants, so they do not touch the two pools the harness exists for.

## Not covered here

The identity-service admin API is its own repo (step h). The forced sign-in, the per-tenant `auth.Config` and the publication work stay out.

## Verified

| Claim | Command |
|---|---|
| All rows, memory | `go test ./identitytest/ -run AttackMatrix` |
| All rows, Postgres with the RLS setting off and on | `go test -p 1 ./identitytest/postgres/ -run AttackMatrix` |
| Whole module | `task check`; `go test -p 1 ./...` |
