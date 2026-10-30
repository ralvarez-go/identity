---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-pool-tenant-and-scope.md]
---

# The tenant is an entity with a store of its own

Step (a) of [ADR 0009](../adr/0009-tenants-above-pools.md). The `tenants` table had no Go model; a pool carried its tenant, but nothing could read the tenant itself. It can now, in Postgres and in memory, and a pool created in an unknown tenant says so instead of failing with a bare foreign-key error.

## What changed

- **`org.Tenant`**: id, code, name, `AdminPoolID`, `DefaultPoolID`, `MaxPools`, `MaxApplications` and `CreatedAt`. `DefaultMaxPools` (100) and `DefaultMaxApplications` (1000) are exported and match the column defaults of migration 048.
- **`org.TenantReader`**, an optional capability next to the other ports: `GetTenant`, `GetTenantByCode` and a keyset-paged `ListTenants`, wired through `Service.GetTenant`/`GetTenantByCode`/`ListTenants`. A repository without it reports `ErrNotSupported`, so an existing adapter keeps compiling. The reads cross pools, so they run on the platform role; on the application role the `tenant_isolation` policy scopes them to the tenant on the context.
- **`ErrTenantNotFound`**: returned by the three reads, and by `CreatePool` when it names a tenant that does not exist (the Postgres adapter maps the foreign-key violation; the memory adapter checks its tenant map).
- **`CreatePool` derives the tenant from the context** (`scope.Tenant`). Without one the pool joins the default tenant, as the column default does. A tenant administrator cannot name another tenant.
- **The memory store seeds the two tenants** migration 048 seeds: the default tenant naming the historical default pool, and the root tenant with no pool yet (its pools stay empty until `EnsureRoot`).
- **`ValidateTenantCode`**: the pool-code shape plus a 55-character ceiling, so the derived `<code>-admin`, `<code>-default` and `<code>-console` codes always fit in the 63-character code pattern.
- **Conformance.** A `Tenants` case (the seeded rows, the by-code read, `ErrTenantNotFound`, paging over a shared database) and an unknown-tenant `CreatePool` assertion in `PoolTenant`, run by both adapters.

## Not yet

The lifecycle (`CreateTenant` in one transaction, `DeleteTenant`, tenant suspension), the quotas, the permission catalog and the platform audit follow in their own commits. The gateway reads of the tenant (a tenant administrator reading its own row) still need the tenant on the context, which `ScopePool` provides.

## Verified

| Claim | Command |
|---|---|
| The seeded tenants and the reads, both adapters | `go test ./org/`, `go test ./org/memory/`, `go test -p 1 ./org/postgres/ -run Conformance` |
| An unknown tenant on `CreatePool` | `go test -p 1 ./org/postgres/ -run 'Conformance/PoolTenant'` |
| The tenant comes from the context | `go test ./org/ -run CreatePoolUsesTheTenantOnTheContext` |
| Whole module | `task check`; `go test -p 1 ./...` |
