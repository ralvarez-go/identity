---
adr: 9
status: accepted
date: 2026-10-29
project: global
---

# A tenant above the pool: the customer boundary and delegated administration

## Context

[ADR 0007](0007-resolve-the-tenant-at-the-edge.md) made the **pool** a boundary and [ADR 0008](0008-bind-credentials-to-the-application.md) bound every
credential to `(pool, application)`. Neither names the **customer**: the party that owns pools and applications, administers them, and is isolated from
every other customer. Today that party is implicit. Operators sit outside the model (identity service keeps a system pool, a protected application and
`EnsureSystem` by hand), nobody but the operator can create a pool, and there is no place for a quota or a per-customer suspension.

The design [tenants above pools](../designs/2026-10-29-tenants-above-pools.md) works out the model. [ADR 0001](0001-feature-modules-own-slice-ports-and-migrations.md)
reserved the name `org/` for end-user organizations; the idea [organization memberships](../ideas/2026-10-29-org-memberships.md) shelves that need, because
a person does not cross tenants. Only identity service, which the owner maintains, needs the layer, and the v3 import-path change already breaks imports.

## Options considered

- **No tenant; keep the pool as the customer.** Nothing to build, but operators stay outside the model, a customer cannot administer its own pools, and
  there is no unit for quotas, suspension or moving a customer to its own instance.
- **A tenant above the pool, a mandatory row (chosen).** One more table and one column; credentials, tokens and the per-instance `auth.Config` do not change.
- **Organizations inside a shared pool (membership layer).** Needed only if one account belongs to several organizations; shelved, not rejected.
- **Suspension.** (A) a flag on the tenant checked at sign-in and refresh; (B) suspend every account of the tenant, which mutates user data and cannot be undone
  cleanly; (C) **pool-level suspension first, and tenant suspension as "suspend all its pools"** (chosen: finer, and useful on its own).

## Decision

1. **A person does not cross tenants.** No single login across tenants; each tenant is isolated from the others.
2. **A tenant always exists, and so do its two pools.** A deployment with one customer has one tenant. Every tenant has a **`TenantDefaultPool`** (where its end users sign up and
   in unless a call names another pool) and an **`TenantAdminPool`** (where its administrators sign in). The `DefaultTenant` adopts what exists before the migration: the pool that
   is `scope.DefaultPoolID` today becomes its `TenantDefaultPool` and every other pre-existing pool joins it (`DefaultTenantID`). Because that pool already holds the customer's
   administrators too, the migration points `DefaultTenant`'s `TenantAdminPool` at the same pool rather than move accounts; a tenant created afterwards gets two separate pools. The
   `RootTenant` has no end users, so its `TenantDefaultPool` is `RootPool`.
3. **Tenants create and administer their own pools and applications.** Each tenant's **admin pool** is created with it and holds its administrators and a console
   application, so no account crosses tenants. Its **default pool** is created with it too. When no pool is named and the instance is not strict, a call acts in the default
   pool of the tenant on its context; in a strict (multi-pool) instance nothing defaults.
4. **The operator is part of the model.** Operators hold **system** permissions in the **root tenant**: a seeded tenant (`RootTenant`, with `RootPool` and a root
   application) that cannot be deleted and is exempt from quotas. It is a distinct row from the default tenant, so a later expansion needs no migration.
   identity service's `EnsureSystem` moves into the library, renamed `EnsureRoot`, as the seed of the root tenant. The operator console stays in the service.
5. **Names.** The concept is *tenant* and the Go package is `org`, with `Tenant` as its root entity (`tenancy` becomes `org`); nothing is reserved for end-user
   organizations. `root` names what is seeded and protected (`RootTenant`, `RootPool`, `RootApp`, `EnsureRoot`); the pool where a tenant's administrators sign in is its `TenantAdminPool` and the one for its end users is its `TenantDefaultPool` (the prefix keeps them apart from `RootPool` and from the `DefaultTenant`; inside `tenants` and `org.Tenant` the fields are the short `admin_pool_id`/`AdminPoolID` and `default_pool_id`/`DefaultPoolID`), and `RootPool` is the root tenant's; `system` names what may be done (permission codes `system:tenant:create`, in the `resource:action`
   form of `auth/rbac.go`). `Membership` keeps its name. `platform` is not a third word for the same thing: it names only the database role with `BYPASSRLS` and its DSN, an infrastructure credential that is neither a person nor a tenant, and it keeps that name. The seeded application flag `applications.is_system` is renamed `is_root` (migration 044, done 2026-10-29), because it marks something seeded and protected.
6. **Rules.** A pool belongs to exactly one tenant and `tenant_id` never changes (the migration backfill is the one exception). The tenant is derived from the pool
   row, never from a token claim or a client value. Credentials stay bound to `(pool, application)`. `auth.Config` stays per instance. Isolation of the consumer's own data
   stays the consumer's.
7. **Isolation in a shared instance is against bugs, not against the operator.** Tenants that do not trust the operator or each other need their own instance.
8. **Row-level security gets a second setting**, `app.tenant_id`, failing closed like the pool one; the edge derives it from the pool and checks they agree. The
   cross-tenant platform operations run on the database platform role with a permission check in Go, never through a policy that lets one tenant id read every tenant.
9. **Quotas** (`max_pools`, `max_applications`) are per tenant (the two pools every tenant is born with count, so a ceiling below 2 is refused), checked in the creating transaction under a lock on the tenant row, set only by the platform in either
   direction, and exempt for the root tenant. Users, plans and billing stay a consumer hook.
10. **Audit of platform actions** is recorded in the system's own pool **and** in the target tenant's admin pool, so the tenant sees what changed what it may do.
11. **Deleting a tenant** is refused while it owns pools other than its admin and default pools, or while those hold users or applications beyond its console (`ErrTenantInUse`,
    like `ErrPoolInUse`); both pools go with it.
12. **Suspension is per pool first (option C).** `user_pools` gains a suspension (a timestamp and a reason) that `CanEnter` checks at sign-in and refresh, revoking the
    pool's credentials in the same transaction through the existing revokers. A tenant's suspension is "suspend all its pools". Access tokens already issued end by their TTL.
    This pool-level piece is additive and independent of the tenant layer, so it can ship first.

13. **Pool administration by a tenant runs on the application role, never on a connection of the tenant's.** No tenant, and no tenant administrator, holds a database connection or a database role: the service connects as its application role and checks the administrator's permission in Go, with the tenant setting (`app.tenant_id`) bounding the rows. Migration 047 reserves renaming and deleting a pool to a superuser or a `BYPASSRLS` role while no tenant exists; when this ADR is implemented, the guard is relaxed for those two operations (`name`, `deleted_at`, `deleted_by`) to a connection whose tenant setting matches the pool's tenant. The suspension and `allow_shared` stay reserved to the platform role, because a tenant must not lift its own suspension or open its own ceiling.

This ADR amends, without editing them: [ADR 0001](0001-feature-modules-own-slice-ports-and-migrations.md) (`org` names the tenant layer, `tenancy` is renamed, end-user
organizations are shelved), [ADR 0007](0007-resolve-the-tenant-at-the-edge.md) (the tenant is derived from the pool row, still never a claim) and
[ADR 0008](0008-bind-credentials-to-the-application.md) (delegated administration extends to the tenant; quotas are the platform's and not delegated).

## Consequences

- **Easier:** operators and customers share one mechanism (permissions in a tenant); a customer can administer its own pools; a customer moving to its own instance is
  a set of pools that is now a row; quotas and suspension have a home.
- **Harder:** a core migration (`tenants`, `user_pools.tenant_id`, the backfill that puts a pool holding an `is_root` application in the root tenant); a second RLS
  setting and the first policy that is not a single equality (`user_pools`: tenant or own pool); a breaking rename of the `tenancy` package for every importer;
  `EnsureRoot` leaving identity service; the `table list` of `validate` and `rls.Enable` growing by `tenants`.
- **Sequence:** the pool suspension first (additive, no tenant needed); then this ADR accepted; then, in the v3 window, the mechanical rename in its own commit, the
  migration, `scope`, the RLS setting, the tenant use cases, `EnsureRoot` and `ensure-admin`, the matrix rows and identity service.
- **Guard to relax:** migration 047's rename and delete guard has to be loosened in the migration that adds `tenant_id`, or a tenant administrator could not manage the pools of their own tenant (decision 13). Keep the suspension and `allow_shared` guard of migration 046 as it is.
- **Revisit:** whether a person ever must cross tenants (the shelved membership layer returns); a per-tenant `auth.Config`; whether platform audit needs a filtered read.
