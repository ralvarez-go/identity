---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, designs/2026-10-29-tenants-above-pools.md, changes/2026-10-30-rename-tenancy-to-org.md, changes/2026-10-30-pool-suspension.md]
---

# The tenants schema (migration 048)

Step 2 of the sequence in [ADR 0009](../adr/0009-tenants-above-pools.md): the core migration. It adds the data model only; the `Tenant` entity and use cases, `scope.WithTenant`, the second row-level-security setting and `EnsureRoot` are the next steps.

## What changed

- **`tenants`**: `id`, `code` (unique among live rows), `name`, `admin_pool_id`, `default_pool_id`, `max_pools` (default 100, at least 2), `max_applications` (default 1000, at least 1), timestamps and soft delete. The two pool columns are NULL only while a tenant is created: one transaction inserts the tenant, inserts its pools and sets them.
- **`user_pools.tenant_id`**, `NOT NULL`, with a foreign key and `DEFAULT` the default tenant, so code that predates tenants and inserts a pool without naming one keeps working. `UNIQUE (id, tenant_id)` backs two composite foreign keys that pin `admin_pool_id` and `default_pool_id` to a pool of the same tenant.
- **Two seeded tenants with well-known ids**: `org.DefaultTenantID` (`...0003`, code `default`) and `org.RootTenantID` (`...0004`, code `root`). The root tenant is identified by its id, so `tenants` has no `is_root` column.
- **Backfill.** A pool that holds a live root application goes to the root tenant; every other pool, deleted ones included, to the default tenant. The default tenant's two pools are the historical default pool. The root tenant's two pools are the pool that holds the root application, or NULL until `EnsureRoot` seeds the root pool.
- **A root application in the default pool is refused**, with a message, instead of guessed: that would make the customer's pool the operators'. Move the root application to a pool of its own first.
- **The `user_pools` guard (migrations 046 and 047) is rewritten**, as [ADR 0009](../adr/0009-tenants-above-pools.md) decision 13 required:
  - `tenant_id` never changes, for anybody, superuser included (a pool is moved by creating a new one);
  - the suspension and `allow_shared` stay reserved to a superuser or a `BYPASSRLS` role;
  - the name and the deletion may also be changed by a connection whose tenant setting (`app.tenant_id`) is the pool's tenant. Nothing sets that setting yet, so nothing changes for an existing deployment until step 3.
- **Rollback** restores the 047 guard and drops the columns and the table.

## Not yet

`tenants` is not under row-level security and is not in the table list of `rls.Enable` or `validate --multi-pool`: its policy reads `app.tenant_id`, which arrives with the next step, together with the `user_pools` policy that lets a tenant list its pools. Until then `tenants` is as exposed as the grants of the application role make it.

## Verified

| Claim | Command |
|---|---|
| The backfill (root pool, customer pools, a deleted root application, no root application, a root application in the default pool, rollback) | `go test -p 1 ./migrate/ -run TenantsMigration` |
| Seeded tenants, the default tenant for a new pool, `tenant_id` immutable, the composite foreign keys, the tenant-aware guard with real roles | `go test -p 1 ./org/postgres/ -run Tenants` |
| Whole module | `task check`; `go test -p 1 ./...` |
