---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenant-entity.md]
---

# The tenant lifecycle: one transaction to create, one rule to delete

Step (b) of [ADR 0009](../adr/0009-tenants-above-pools.md). A tenant is now created whole — the row, its two pools and its console application — and deleted only when nothing but the console lives in it.

## What changed

- **`org.TenantWriter`** (optional capability): `CreateTenant`, `DeleteTenant` and `SetTenantQuotas`, implemented by both adapters.
- **`Service.CreateTenant`** validates the code (`ValidateTenantCode`), trims the name, fills `DefaultMaxPools`/`DefaultMaxApplications` when the caller names none, and refuses a ceiling without room for the two pools and the console (`ErrInvalidQuota`). It then generates the id and calls the store, which does the whole thing in one transaction:
  1. `tenants` row (`admin_pool_id` and `default_pool_id` NULL, they form a cycle with `user_pools`);
  2. the admin pool (`<code>-admin`) and the default pool (`<code>-default`), both in the tenant;
  3. the console application (`<code>-console`) in the **admin** pool;
  4. the two pool ids on the tenant row.
  `TenantAdminPoolCode`, `TenantDefaultPoolCode` and `TenantConsoleCode` are exported so a consumer derives the same names. A collision answers `ErrTenantCodeTaken`, `ErrPoolCodeTaken` or `ErrApplicationCodeTaken`.
- **`Service.DeleteTenant`**, under a `FOR UPDATE` lock on the tenant row: `ErrRootTenantProtected` for the root tenant, `ErrTenantInUse` while the tenant owns a live pool beyond its two, or while those two hold live users or applications beyond the console. Otherwise it soft-deletes the console (tombstoning its code, as `DeleteApplication` does), both pools and the tenant. The default tenant is refused because it owns every pre-existing pool.
- **`Service.SuspendTenant`/`ResumeTenant`** are "suspend every pool": they walk the tenant's pools (`ListPoolsByTenant`, a new paged read) and call `SuspendPool`/`ResumePool` for each, so the timestamp, the reason, the credential revocation and the `pool.suspend`/`pool.resume` events are the ones already built. An empty reason is `ErrSuspensionReason`; an unknown tenant is `ErrTenantNotFound`. The writes are per pool, so a failure leaves the pools it reached suspended (fail closed) and the caller retries.
- **Conformance.** `TenantLifecycle` (the two pools, the console, deletion of the three rows, `ErrTenantNotFound` twice), `TenantInUse`, `TenantCodeUnique` and `RootTenantProtected`, run by both adapters; the service cases over the in-memory store cover the defaults, the validation and the tenant-wide suspension.

## Not yet

The quota **enforcement** (a ceiling is validated here but nothing counts yet) is step (c); `SetTenantQuotas` exists and writes, with the service check and the audit in the next commits. The in-memory store cannot see users, so it cannot refuse `DeleteTenant` for them, exactly as `DeletePool` documents.

## Verified

| Claim | Command |
|---|---|
| Create/delete, both adapters | `go test -count=1 ./org/memory/`, `go test -count=1 -p 1 ./org/postgres/ -run Conformance` |
| Validation and tenant-wide suspension | `go test ./org/memory/ -run 'TestCreateTenant\|TestDeleteTenant\|TestSuspend'` |
| Whole module | `task check`; `go test -p 1 ./...` |
