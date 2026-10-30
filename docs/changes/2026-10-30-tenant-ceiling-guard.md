---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, guides/privilege-model.md, guides/row-level-security.md, changes/2026-10-30-tenant-quotas.md]
---

# The ceilings of a tenant are the platform's: migration 049 guards the `tenants` row

## Why

ADR 0009, decision 13, says a tenant must not lift its own suspension or **open its own ceiling**. Migration 046 enforced
that for the columns of `user_pools` that belong to the platform, and 048 relaxed the guard for the name and the deletion
of a pool a tenant owns. The `tenants` table had no guard at all: its policy is `tenant_isolation` (`id =
app.tenant_id`) for every command, so a connection whose tenant setting was the row's could run

```sql
UPDATE tenants SET max_pools = 999999 WHERE id = <its own id>;
```

and pass. `SetTenantQuotas` is platform-only in Go (`requirePlatform`), but the database did not back it, and a bug or a
buggy caller on the application role would have won. The tenant attack row "a tenant cannot set its ceiling" was proved
only in Go.

## What changed

- **Migration 049** adds `tenants_platform_columns_guard`, a `BEFORE UPDATE` trigger on `tenants` with the shape of 046
  and 048: it reads `pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)` and, for any other role,
  refuses a change to `id`, `max_pools`, `max_applications`, `code`, `deleted_at`, `deleted_by`, `admin_pool_id` or
  `default_pool_id` with SQLSTATE `42501`. Rewriting the same value is always allowed.
- **`name` stays writable** for the tenant's own row: the permission catalog grants `tenant:update` for renaming the
  tenant, and the policy already bounds the row to its tenant. There is no `RenameTenant` use case yet; the guard leaves
  room for it.
- **The store maps the refusal**: `SetTenantQuotas` and the tenant soft delete answer `org.ErrPlatformRoleRequired`
  instead of a raw Postgres error, the same way the pool suspension does (`platformOrWrap`).
- The migration comment reserves the counter columns (`pool_count`, `application_count`) for the same guard, with the
  `pg_trigger_depth() > 0` exemption the maintaining trigger would need. They do not exist yet.

## Impact and migration

A deployment that applies 049 and calls `SetTenantQuotas` (or deletes a tenant) through the **application** role with the
tenant on the context now gets `ErrPlatformRoleRequired`: those are platform operations and need the platform DSN, as
[the row-level security guide](../guides/row-level-security.md) already says. Without the tenant setting the policy hides
the row and the call still answers `ErrTenantNotFound`, as it did. The request path is unaffected — it never writes the
`tenants` row. No data migration: the trigger applies to new writes only, and nothing existing needs a backfill.

Still open, in the same family: the quota is counted in Go and a direct `INSERT` into `user_pools`/`applications` bypasses
it (a trigger on insert, proposed 050), `applications.is_root` has no guard, and the stored counters (c-bis) wait for the
owner.

## Verified

| Claim | Command |
|---|---|
| The tenant cannot raise its ceiling, change its code, delete itself or repoint its pools; it can rename itself | `go test ./org/postgres/ -run TestTenants_theGuardKeepsThePlatformColumnsFromTheTenant` |
| `SetTenantQuotas` on the application role answers `ErrPlatformRoleRequired` | `go test ./org/postgres/ -run TestTenants_SetTenantQuotasNeedsThePlatformRole` |
| The migration creates the trigger, the superuser keeps the row, and the rollback removes trigger and function | `go test ./migrate/ -run TestTenantsGuardMigration` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
