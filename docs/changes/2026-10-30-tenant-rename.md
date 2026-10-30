---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, guides/privilege-model.md, changes/2026-10-30-tenant-permissions.md, changes/2026-10-30-tenant-ceiling-guard.md]
---

# A tenant can rename itself: `RenameTenant`

## Why

The permission catalog declares `tenant:update` for a tenant administrator ([the permissions](2026-10-30-tenant-permissions.md)),
and migration 049 deliberately leaves the `name` column writable for the tenant's own row. Nothing exercised either: the
tenant layer could create, delete, suspend and re-ceiling a tenant, but not rename one, so the permission was a promise
without a use case.

## What changed

- **`org.TenantRenamer`** (one method) and its implementations in `org/postgres` and `org/memory`: `RenameTenant` writes
  the name of a live tenant or returns `ErrTenantNotFound`. It is a separate optional capability, like `PoolRenamer`, so
  `TenantWriter` does not grow.
- **`Service.RenameTenant`** trims and validates the name (`ErrInvalidName`), refuses a context scoped to another tenant
  (`ErrTenantMismatch`) and lets through the platform (no tenant), the root tenant's operators and the tenant itself. A
  new `requireTenantAccess` holds that rule; `requirePlatform` keeps its stricter one for the lifecycle and the ceilings.
- **Audit**: a platform rename writes `tenant.update` in the root tenant's pool **and** in the target tenant's admin
  pool (decision 10); a tenant renaming itself writes only in its own admin pool, because the operator is not the one who
  changed it.
- A storetest row (`TenantRename`) runs over both adapters.

## Impact and migration

Additive: no migration, no change to `TenantWriter`, no change to any existing call. A deployment that wants the tenant
to rename itself wires the permission check on its side (the library keeps no user store), exactly as with the other
tenant permissions.

## Verified

| Claim | Command |
|---|---|
| A tenant renames itself; the platform and the root tenant rename any; another tenant is refused | `go test ./org/memory/ -run TestRenameTenant` |
| The name changes on both adapters and an unknown tenant is `ErrTenantNotFound` | `go test ./org/postgres/ ./org/memory/ -run TestStore_Conformance` |
| A self-rename audits only its own pool; the platform's rename audits both | `go test ./org/ -run TestTenantAudit` |
| Nothing else moved | `go test -p 1 ./...`; `task check`; `docs_lint.py docs` |
