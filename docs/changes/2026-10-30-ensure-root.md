---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, designs/2026-10-29-tenants-above-pools.md, changes/2026-10-30-tenants-schema.md, guides/privilege-model.md]
---

# `EnsureRoot` seeds the root tenant, and `EnsureRootAdmin` is the shared bootstrap

## Why

Migration 048 seeds the root tenant without pools: `admin_pool_id` and `default_pool_id` stay `NULL` until something
creates the root pool (unless the database already had a pool holding a root application, which the migration adopts).
ADR 0009 (decision 4) moves identity service's `EnsureSystem` into the library, renamed `EnsureRoot`. The owner confirmed
on 2026-10-30 that `ensure-admin` runs it, that `RootPool` and `RootApp` are identified by what the root tenant holds and
then by their derived code, that the loser of a race adopts the winner's row, and that no new fixed id is introduced.

## What changed

- **`org.Service.EnsureRoot`** returns an `org.Root` (tenant, pool, application). The pool is the one the root tenant
  already names, else the live pool with code `root-admin` (`TenantAdminPoolCode(RootCode)`), else a new one in the root
  tenant; it is named on the tenant as both its admin pool and its default pool. The application is the root application
  the pool already holds, else a new `root-console`. A seeded code held by a row of another tenant is
  `org.ErrRootCodeConflict`. It is platform work (`requirePlatform`).
- **Races**: creation answers `ErrPoolCodeTaken` / `ErrApplicationCodeTaken` to the loser, which reads the winner's row;
  naming the pools writes only a tenant that has none, so a second writer changes nothing and re-reads.
- **`org.TenantPoolNamer`** (one method, `NameTenantPools`) with the Postgres query `name_tenant_pools.sql` and the
  in-memory implementation. It is a separate optional capability: `TenantWriter` does not grow, and `EnsureRoot` reports
  `ErrNotSupported` over a repository without it. A storetest row (`TenantPoolNaming`) runs over both adapters.
- **`identity.Service.EnsureRootAdmin(ctx, seeder, email, password)`** (the `RootSeeder` interface, satisfied by
  `org.Service`) seeds the root, then runs `EnsureAdmin` in the root tenant, pool and application, so the first operator is
  born in the root pool. `EnsureAdmin`'s rules for an existing account are unchanged.
- New constants: `org.RootCode` (`"root"`) and `org.Root`.

## Not done

- The `identity ensure-admin` **command** is not built, and it will not be (owner's decision, 2026-10-30,
  [ADR 0010](../adr/0010-tenant-layer-implementation-decisions.md)): the CLI does not see the dependency graph (hashers,
  keys, stores), so it cannot construct an `identity.Service` without stubbing six of the ten ports `New` requires. The consumer (identity service)
  calls `EnsureRootAdmin` at startup or from its own one-off command; moving its `EnsureSystem` is that repo's work.
- The in-memory store does not enforce `ErrRootApplicationPool` (only migration 051 does); a gap that predates this change.

## Impact and migration

Additive: no migration (053 stays free), no change to any existing call. A deployment migrated from `EnsureSystem` keeps
its own pool and root application, which `EnsureRoot` adopts.

## Verified

| Claim | Command |
|---|---|
| Seeds, is idempotent, adopts an existing root pool, refuses a squatted code, is platform-only, survives concurrent callers | `go test -race ./org/memory/ -run EnsureRoot` |
| The same on Postgres, inside a rolled-back transaction, and `NameTenantPools` leaves a named tenant alone | `go test ./org/postgres/ -run 'EnsureRoot\|NameTenantPools'` |
| The conformance row over both adapters | `go test ./org/... -run 'Test.*/TenantPoolNaming'` |
| The bootstrap creates the administrator in the root pool | `go test ./identitytest/ -run EnsureRootAdmin` |
