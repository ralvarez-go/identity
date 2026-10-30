---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, designs/2026-10-29-tenants-above-pools.md, guides/row-level-security.md, changes/2026-10-29-multi-pool-phase-1.md]
---

# Pool-level suspension

First step of [ADR 0009](../adr/0009-tenants-above-pools.md): additive, and it needs no tenant. A later tenant suspension is "suspend every pool of the tenant".

## What changed

- **Migration 045** adds `user_pools.suspended_at` and `suspended_reason`, set together or not at all (`CHECK`). A live pool has neither.
- **`tenancy`.**
  - `Pool.SuspendedAt`, `Pool.SuspendedReason` and `Pool.Suspended()`, read by `GetPool`, `GetPoolByCode` and `ListPools`.
  - Optional port `PoolSuspender` (`SuspendPool`, `ResumePool`), implemented by Postgres and memory and covered by a `storetest` case both run. Suspending again replaces the reason and keeps the first time; resuming a live pool is not an error; an unknown pool is `ErrPoolNotFound`.
  - `Service.SuspendPool(ctx, poolID, reason)` and `ResumePool`. A blank reason is `ErrSuspensionReason`. Over a repository without the capability: `ErrNotSupported`.
  - `CanEnter` refuses a user of a suspended pool with `ErrNotPermitted` joined with `ErrPoolSuspended`, so a consumer that maps `ErrNotPermitted` keeps working, and `auth` reports it as `ErrNotMember`. It costs one extra read of the pool on the sign-in and refresh path, and only when the repository can suspend.
  - Optional `PoolRevoker` on the credential revoker, and `WithAuditor` with the `Auditor` port (`pool.suspend`, `pool.resume`, with the reason).
- **Revoking everything a pool holds.** `RevokeAllByPool` on `auth/postgres`, `auth/memory` (store and trusted devices), `pat/postgres` and `pat/memory` (access, refresh and one-time tokens, remembered devices, PATs; shared or not), composed by `identity.CredentialRevoker.RevokePool`. The existing `RevokeShared` only cuts shared credentials.
- **Matrix row** "a suspended pool is closed and another is not", in memory and on Postgres with the RLS setting on and off: a suspended pool's user cannot sign in, its session is revoked (not merely refused), its access token stops validating, another pool is untouched, and resuming reopens sign-in without reviving the revoked session.

## Decisions and limits

- **Order.** The suspension is written first, so a failed sweep leaves the pool closed; the revoker's error is returned so the caller runs the sweep again (it is idempotent). Access tokens already issued also stop, because the sweep revokes them; where no revoker is wired they end by their TTL.
- **Manual only.** There is no automatic end date (unlike `SuspendAccount`); resume is an explicit call.
- **Platform role only, enforced by the database (migration 046).** The `user_pools` policy lets any role write its own pool's row, so a trigger refuses a change to `suspended_at`, `suspended_reason` or `allow_shared` unless the connecting role is a superuser or has `BYPASSRLS`. The store reports it as `tenancy.ErrPlatformRoleRequired` (SQLSTATE 42501). Writing the same value is allowed, so an application role can still rewrite the pool settings it owns (`session_scope`, `pat_scope_max`) with the ceiling carried along unchanged. **`allow_shared` is now guarded too**, because it had the same documented rule (platform only) and the same hole; a deployment that changed it through the application role must switch that call to the platform role. Renaming and deleting a pool are guarded by migration 047, which extends the same trigger to `name`, `deleted_at` and `deleted_by` (see below).
- **Audit.** `identity.NewPoolAuditor(recorder, identity.WithPoolAuditActor(fn))` adapts the auth store (or any `auth.AuditRecorder`) to `tenancy.Auditor`. `pool.suspend` and `pool.resume` become audit events, with the reason in the detail, written in the affected pool's own trail even though the platform call carries no pool. The library keeps no actor on the context, so the deployment names one with `WithPoolAuditActor`; without it the event has no actor. It is best-effort: a failing audit store is logged and never undoes the suspension. Proved against the Postgres audit store (`TestIntegrationPoolSuspensionIsAudited`). The in-memory auth store has no audit trail, so the memory matrix does not assert it.
- **Test fix found on the way.** The `Pools` conformance case listed only the first page of pools in a database that other tests had filled, so it failed at random; it now pages through all of them.

## Verified

| Claim | Command |
|---|---|
| The store behaves the same in memory and Postgres | `go test ./tenancy/memory/`, `go test -p 1 ./tenancy/postgres/` (`PoolSuspension`) |
| Entry, revoker, audit, capability | `go test ./tenancy/` |
| Bulk revocation | `go test ./auth/memory/ ./pat/memory/`, `go test -p 1 ./auth/postgres/ ./pat/postgres/ -run RevokeAllByPool` |
| End to end, RLS on and off | `go test -p 1 ./identitytest/...` |
| Whole module | `task check`; `go test -p 1 ./...` |

## Rename and delete (migration 047)

The same hole existed for `RenamePool` and `DeletePool`: the `user_pools` policy lets a role write its own pool's row, so an application role could rename or delete the pool it serves. Migration 047 replaces the guard function so it also refuses a change to `name`, `deleted_at` or `deleted_by` from a role that is neither a superuser nor `BYPASSRLS`; the store answers `tenancy.ErrPlatformRoleRequired`. Rewriting the same value stays allowed. This can break a deployment that renamed or deleted pools through the application role: use the platform role. Proved with real roles by `TestRowLevelSecurity_OnlyThePlatformRoleRenamesOrDeletesAPool`; no test or code in this repo did it through the application role.

This rename and delete guard is provisional: [ADR 0009](../adr/0009-tenants-above-pools.md) (decision 13) has a tenant administrator manage the pools of their own tenant through the service's application role, so the guard of migration 047 is relaxed for those two operations when tenants are implemented. The suspension and `allow_shared` guard of migration 046 stays.
