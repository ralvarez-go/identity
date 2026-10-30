---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, changes/2026-10-30-tenants-schema.md, guides/row-level-security.md]
---

# The tenant on the context, and its row-level security

Step 3 of the sequence in [ADR 0009](../adr/0009-tenants-above-pools.md): the second setting and the policies. The `Tenant` entity, the use cases and the derivation of the tenant from the pool row are the next pieces.

## What changed

- **`scope`.** `WithTenant`, `Tenant`, `HasTenant`, `RequireTenant`, `ErrNoTenant`, `TenantSettingName = "app.tenant_id"` and `TenantSetting`. **There is no default tenant**, unlike the default pool: a default would let any pool-scoped call with no tenant read every pool of the default tenant through the new `user_pools` policy, so an absent tenant stays absent and the setting is simply not set. This corrects the wording of rule R4 of the design, which spoke of a fixed default tenant "as with `scope.DefaultPoolID`": the default tenant exists as a row, not as a fallback on the context.
- **The five Postgres stores** (`user`, `auth`, `pat`, `org`, `serviceaccount`) set `app.tenant_id` next to `app.pool_id` whenever they are built with `WithRowLevelSecurity()`, but only when the context carries a tenant.
- **Policies** (`migrations/rls/enable.sql`, repeatable as before):
  - `tenants`: `tenant_isolation`, `id` equals the tenant setting.
  - `user_pools`: `pool_isolation`, now `id` equals the pool setting **or** `tenant_id` equals the tenant setting, so a pool-scoped call reads its own row and a tenant-scoped one lists the pools of its tenant, and may create one in its own tenant and in no other (`WITH CHECK`). It is the first policy that is not a single equality.
  - With neither setting, nothing is visible: both fail closed.
- **The registry.** `tenants` joins `rls.Core`. `rls.Area` gains `Isolation` and `IsolationPolicy(table)`: the policy that isolates a table when it is not the equality of `pool_id` (the old `PoolColumns` override for `user_pools` is gone). `validate --multi-pool` compares each table with its own expected policy by name, command and predicate, so `tenants` under the pool policy's name, or `user_pools` with only the old equality, is reported.
- **Tests** against real Postgres: what each combination of settings sees in `tenants` and `user_pools`, the `WITH CHECK` refusal, the registry against the live catalog, and the unit rows for the new expectations.

## A note on the settings

`set_config(..., true)` lasts for the whole transaction. A test (or a caller) that reuses one transaction for several scopes must set both settings every time, empty when they do not apply, or the previous value leaks into the next read. The stores run each call in its own batch and are not affected.

## Not yet

The tenant is not derived from the pool row, and nothing checks that the tenant and pool settings agree (a pool-scoped call and a tenant-scoped one are both allowed); that, the `Tenant` entity and the use cases come next. A database set up with the older `enable.sql` fails `validate --multi-pool` for `tenants` and for the new `user_pools` policy until `rls.Enable()` is applied again, which is the intended signal.

## Verified

| Claim | Command |
|---|---|
| The tenant on the context and the setting | `go test ./scope/` |
| What each setting sees, the `WITH CHECK`, repeatability and the area registry | `go test -p 1 ./migrations/rls/` |
| The validator against the live catalog, including the `OR` policy | `go test -p 1 ./internal/deploycheck/` |
| Whole module | `task check`; `go test -p 1 ./...` |
