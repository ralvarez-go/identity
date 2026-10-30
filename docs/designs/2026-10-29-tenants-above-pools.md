---
status: active
project: identity
date: 2026-10-29
related: [adr/0009-tenants-above-pools.md, adr/0001-feature-modules-own-slice-ports-and-migrations.md, adr/0007-resolve-the-tenant-at-the-edge.md, adr/0008-bind-credentials-to-the-application.md, designs/2026-10-29-deployment-and-consumption-models.md, designs/2026-10-29-multi-pool-hardening.md, reviews/2026-10-26-better-auth-comparison.md, ideas/2026-10-29-org-memberships.md, backlog/identity.md]
---

# Tenants above pools: the customer boundary and delegated administration

Nothing here is built. This design fixes the model so the changes it implies can be sized and ordered. Every question is answered; the decision record is [ADR 0009](../adr/0009-tenants-above-pools.md) (accepted 2026-10-30).

## Decisions taken (owner, 2026-10-29)

1. **A person does not cross tenants.** There is no single login for several tenants. Each tenant is isolated from the others. This removes the main driver for a membership layer inside a shared pool; that work is shelved in [the org-memberships idea](../ideas/2026-10-29-org-memberships.md).
2. **A tenant always exists, with a `TenantDefaultPool` and an `TenantAdminPool` (owner, 2026-10-29).** A deployment with one customer has one tenant. The default pool is no longer a global constant: it is a column of the tenant, and `scope.DefaultPoolID` becomes the `TenantDefaultPool` of the `DefaultTenant`.
3. **Tenants create their own pools and applications.** The operator stops being a role outside the model and becomes part of it (see *Administration*).
4. **Tenants do not trust each other.** A tenant may run in its own instance, or share one. The two guarantees differ and are stated in R5.
5. **The concept is *tenant*; the Go package is `org`.** `tenancy` and the new layer are one module. This reuses a name that [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md) and the [Better Auth review](../reviews/2026-10-26-better-auth-comparison.md) reserved for end-user organizations (open question 2).
6. **The only consumer that needs it is identity-service**, which the owner maintains. It is the named consumer that the adoption plan's "on demand" tier asks for. Breaking changes are acceptable and ride on the v3 import-path change (backlog: ADR 0005, "the path change already breaks imports").
7. **Each tenant has a admin pool**, created with the tenant, with an application (its console) where its administrators sign in. Administrators do not live in a shared pool, so no account crosses tenants.
8. **The operator is part of the model.** The operator is a person who holds platform permissions in the **system tenant**, a seeded tenant that cannot be deleted. What identity-service builds today (a system pool that holds operators only, a protected administration application and `EnsureRoot`) moves into the library as the seed of the system tenant. The operator console stays in the service.
9. **Quotas are per tenant**, owned by the platform (see *Quotas*).

## Approach

<!-- diagram: docs/diagrams/tenant-hierarchy.mmd -->
```mermaid
flowchart TD
    subgraph root["Root tenant (seeded, protected)"]
        rootpool["RootPool"] --> rootapp["RootApp<br/>is_root"]
    end
    subgraph customer["A tenant"]
        admin["TenantAdminPool<br/>code-admin"] --> console["console application<br/>code-console"]
        def["TenantDefaultPool<br/>code-default"] --> users["end users"]
    end
    tenant["Tenant<br/>max_pools, max_applications"] --> admin
    tenant --> def
```
<!-- /diagram -->

```
tenant        the customer: isolation and administration boundary
  └── pool          an identity directory: users, credentials, sessions (unchanged)
        └── application   a client: code, audience, membership rules (unchanged)
```

A tenant holds one pool or several. One pool shared by several applications gives a shared user base (one login across those applications). One pool per application gives each application its own users. Both exist today; the only new thing is the grouping above the pool. The tenant is also the natural unit when a customer moves to its own instance: the deployment document's "split at the trust domain" moves a set of pools, and that set is now a row.

| Term | Meaning |
|---|---|
| **Tenant** | A customer. Owns pools and applications, and the people who administer them |
| **Pool** | An identity directory and data boundary. Email is unique per pool |
| **Instance** | One deployment: one DSN, one key set, one operator. The trust boundary |
| **System tenant** | The tenant the operators belong to. Seeded, never deletable, exempt from quotas. It is the "master" tenant; there is no separate master concept |
| **Default tenant** | The tenant that owns the default pool and every pool that existed before the migration. A customer tenant, distinct from the system tenant |
| **Admin pool** | A tenant's pool for its own administrators, with its console application |
| **Operator** | A person who holds platform permissions in the system tenant. Not the database role |

### Rules

- **R1.** A pool belongs to exactly one tenant, and `tenant_id` never changes after the pool exists. Moving a pool is "create a new one and migrate its users", the same rule ADR 0008 applies to `RepointApplication`. The one exception is the migration's backfill (see *Schema*).
- **R2.** The tenant is derived from the pool row. It is never a token claim and never a value the client supplies (ADR 0007).
- **R3.** Credentials do not change. Every credential stays bound to `(pool, application)` (ADR 0008). A person is one user in one pool.
- **R4.** A fixed `DefaultTenant` owns the legacy default pool as its `TenantDefaultPool`, so a single-customer deployment sees no change, as with `scope.DefaultPoolID`.
- **R5.** Isolation. In a shared instance, tenants are isolated by code and row-level security, against bugs and not against the operator. Tenants that do not trust the operator or each other need their own instance ([deployment models](2026-10-29-deployment-and-consumption-models.md)). A dedicated instance still has a system tenant, whose operators are whoever runs that instance, and one or more customer tenants. The tenant layer does not change the guarantee; it makes the boundary explicit and administrable.
- **R6.** `auth.Config` stays per instance. A tenant needing its own MFA, SSO or password policy runs its own instance.
- **R7.** Isolation of the consumer's business data is the consumer's. The library isolates its own tables; a pool or a tenant does not filter a consumer's `orders` table.

### Administration

- A **tenant administrator** creates, renames and deletes the pools and applications of their own tenant, and manages their settings. ADR 0008's rules carry over: narrowing is cheap, widening needs a fresh session and, optionally, N approvers.
- **Platform permissions** (create, suspend or delete a tenant, list tenants, set quotas, prune) are checked on the system tenant's own application. The **operator** holds them, so the operator is part of the model, not outside it. A tenant administrator holds none: the permission catalog they sign in with is their tenant's.
- The system tenant's administrators are ordinary tenant administrators of it **and** hold the platform permissions. Two levels, one mechanism.
- The **database platform role** (`BYPASSRLS`, for jobs and the application-row lookup) stays an infrastructure credential. It is not a person and not a tenant. Platform operations that cross tenants (list all tenants, set a quota) run on that role's connection with a permission check in Go, like the cross-pool reports today, and never through a row-level-security exemption for the system tenant. A policy that lets one tenant id read every tenant would make a wrongly set `app.tenant_id` a total leak.
- The library exports the permission codes and enforces the structural guardrails; the consumer maps permissions to roles, as in ADR 0008.

### Tenant lifecycle

- **Create** (platform): one transaction creates the tenant, its admin pool, its default pool and its console application (in the admin pool), and sets `tenants.admin_pool_id` and `tenants.default_pool_id`. The first tenant administrator is created by the operator.
- **Suspend** (platform): see open question 3. Today suspension exists only per **account** (`SuspendAccount`, with a reason and an end); there is no pool-level or tenant-level suspension.
- **Delete** (platform): refused while the tenant owns pools other than its admin pool (`ErrTenantInUse`, like `ErrPoolInUse`); see open question 6.

## Components and interfaces

### Schema (core, numbered, forward-only)

- `tenants` (id, code unique among live rows, name, `admin_pool_id`, `default_pool_id`, `max_pools`, `max_applications`, timestamps, soft delete) and `user_pools.tenant_id NOT NULL` with a foreign key. The two foreign keys form a cycle, so `admin_pool_id` and `default_pool_id` are nullable and set in the transaction that creates the pools. For the `DefaultTenant` both point at the legacy default pool (its administrators already live there); for the `RootTenant` both are `RootPool`. A tenant created afterwards has two distinct pools.
- **Backfill.** The migration inserts the default tenant and the system tenant. Every existing pool goes to the default tenant, except a pool that holds an `is_root` application (identity-service's system pool), which goes to the system tenant. This is the only time a pool's tenant is assigned by anything but its creation.
- This is a **core** change, not an opt-in slice: the tenant is mandatory (decision 2), and an opt-in slice cannot add a column to a core table (ADR 0001).
- Nothing changes in the credential tables. A pool belongs to one tenant, so a credential's tenant is derived through its pool.

### Scope

- `scope.WithTenant`, `scope.Tenant`, `scope.RequireTenant` and `scope.TenantSettingName = "app.tenant_id"`, next to the pool equivalents. The edge derives the tenant from the pool it resolved and checks that it matches the pool row's tenant, so the two settings cannot disagree.

### Row-level security

- A second setting, `app.tenant_id`; both fail closed when unset.
- `tenants`: `id` equals the tenant setting.
- `user_pools`: `tenant_id` equals the tenant setting **or** `id` equals the pool setting, so a pool-scoped call reads its own row and a tenant administrator lists their pools. Two equalities and no subquery, but the first policy that is not a single equality; the guide and the conformance suite must say so.
- Pool-scoped tables are unchanged. A tenant administrator who acts on several pools sets the pool per call.
- The table list that `rls.Enable` and `validate --multi-pool` use comes from the installed schema areas, not a fixed 18 (see the L0-15 note in the [hardening design](2026-10-29-multi-pool-hardening.md)); `tenants` joins it. `enable.sql` stays repeatable and `validate` reads the catalog.

### Host map and `validate`

- `HostApplication` is unchanged and the tenant is derived. `validate --mapping` (L0-15) also compares the tenant, through the shared `ApplicationRef`/`Application.Verify` comparison in the new module.
- **Self-service needs a dynamic source.** An application a tenant creates needs a `host → application` entry, and the S1 map is static (ADR 0007). Creating the rows is data; routing a new host needs a redeploy or an `ApplicationSource` the consumer supplies (S2/S3).

### Module

- `tenancy` becomes **`org`**. The root entity is `Tenant`; `Pool` and `Application` keep their meaning inside it. The adapters (`org/postgres`, `org/memory`) and the `storetest` suite follow. `internal/archtest` swaps the slice name.
- identity-service's `EnsureSystem` moves into `org`, renamed `EnsureRoot` (owner, 2026-10-29): it seeds the system tenant, its admin pool and its protected administration application, and keeps the race protection it has today (the loser of two concurrent processes adopts what the winner made). The `is_root` flag on `applications` already exists in the library.
- `CanEnter` (`tenancy/service.go`, the gate called at issue and refresh) is where a tenant's state would be checked, if open question 3 adds suspension.

### Quotas

- `tenants.max_pools` and `tenants.max_applications`, checked by the create use case in the same transaction, holding a lock on the tenant row so two concurrent creations cannot both pass the limit. A generous default applies; the system tenant is exempt.
- **Only the platform sets them**, in either direction. A tenant administrator cannot change their own ceiling, so the delegation rule of ADR 0008 (narrow cheaply, widen with a fresh session) does not apply: the tenant does not own this value.
- Users per tenant, plans and billing are not in the library. They are a consumer hook before the create call, reusing the existing hook pattern, because the user count sits on the sign-up path and depends on the plan.

### Names (proposed, open question 1)

| Thing | Name |
|---|---|
| Package, root entity, table, id | `org`, `org.Tenant`, `tenants`, `TenantID` |
| Context | `scope.WithTenant`, `scope.RequireTenant`, setting `app.tenant_id`, `DefaultTenantID` |
| Administrators' pool | `TenantAdminPool`; column `tenants.admin_pool_id`, field `Tenant.AdminPoolID` |
| End users' pool | `TenantDefaultPool` (one per tenant); column `tenants.default_pool_id`, field `Tenant.DefaultPoolID` |
| Seeded, protected rows | **`root`**: `RootTenant`, `RootPool`, `RootApp` (the root application). Every other tenant's administrators sign in in its `TenantAdminPool`; the root tenant's admin pool is `RootPool`. The column `applications.is_system` was renamed `is_root` (migration 044) |
| Privileges | **`system`**: permission codes such as `system:tenant:create`. The database platform role keeps its name until the rename window |
| Tenant permission codes | `pool:create`, `pool:delete`, `application:create`, `tenant:update`, in the `resource:action` form of `auth/rbac.go` |
| Application membership | `Membership` keeps its name; nothing is renamed |

The rule: `root` names what is seeded and protected; `system` names what may be done. Decided 2026-10-29 (owner): one word instead of `system` and `platform`, and `root` for the seeded rows. Read `system tenant` elsewhere in this document as the root tenant, and `platform permission` as a system permission.

## Impact

Counted in the repository on 2026-10-29.

| Area | Change | Breaking | Size |
|---|---|---|---|
| Schema | `tenants`, `user_pools.tenant_id`, default and system tenants, backfill (one numbered migration) | no | small |
| `scope` | tenant functions and setting | no (additive) | small |
| RLS | second setting, two policies, `enable.sql`, `validate` | no | medium |
| `tenancy` → `org` | package rename, the `Tenant` entity, `AppMembership`, ports, errors, sqlc config, archtest | **yes** | 247 non-test Go files mention "pool"; most do not move, but every importer of `tenancy` changes |
| Permissions | tenant and platform permission codes, guardrails, approvals reuse | no | medium |
| Quotas | `max_pools` and `max_applications`, row lock in the create use case | no | small |
| Lifecycle | create tenant (atomic with admin pool and console), delete, and suspend if adopted | no | medium |
| `EnsureSystem` → `EnsureRoot` | moves from identity-service into `org`, renamed; the service keeps the operator console | **yes** (service) | small |
| `identitygin` | none for the map; `validate --mapping` and docs | no | small |
| `identity-service` | tenant-scoped admin API and console; 35 files mention `pool_id` | **yes** (its own contracts) | large, owner-maintained |
| Docs | a new ADR amending the terms in ADR 0001, 0007 and 0008; "business tenant" wording in the deployment and hardening designs; the guides | no | medium (49 docs mention "pool") |

What does **not** change: the credential tables, the token format, the `client_id` binding, the session-scope rules, the per-instance `auth.Config`, and the stores' pool filters.

## Attack-matrix rows to add

| Row | Expected |
|---|---|
| A tenant administrator of A acts on a pool or application of B by id | not found |
| A request names a tenant (header, claim, body) | ignored; the tenant comes from the pool row |
| The tenant setting and the pool setting disagree | refused, fail closed |
| Concurrent creations at the quota limit | exactly the limit succeeds |
| A tenant administrator sets a quota or uses a platform permission | refused |
| A pool is moved to another tenant | refused (R1) |
| The system tenant is deleted, suspended by a non-operator, or counted against a quota | refused or exempt as designed |
| A suspended tenant (if adopted) signs in or refreshes | refused, credentials revoked |

Each runs in memory and on Postgres, with row-level security on and off, like the rest of the matrix.

## Risks

- **Same-instance isolation is against bugs.** — State it in the ADR; add the rows above; recommend an instance per tenant for customers who require more.
- **A second RLS setting adds a failure mode** (one set, the other forgotten). — Fail closed on each; the edge checks they agree; conformance rows under both RLS modes.
- **Privilege escalation through delegation.** A tenant administrator can create pools and applications. — Ceilings set by the platform, narrow-only for settings the tenant owns, N-approver widening, quotas, and no tenant permission reaching another tenant's rows.
- **First-administrator bootstrap.** The system tenant must exist before anyone can create anything. — The deployment runs the relocated `EnsureRoot` through `identity.Service.EnsureRootAdmin` at start-up; there is no `identity ensure-admin` command (ADR 0010). An operator creates each tenant, its admin pool and its first administrator.
- **Platform actions on a tenant leave no trail in that tenant.** Audit is per pool, so an operator's quota change would sit in the system pool. — Open question 4.
- **Rename churn.** — Do it in the v3 window, mechanically, in its own commit before any behavior change.

## Decision record

A new ADR (0009) would record decisions 1 to 9 and these amendments, since an accepted ADR is not edited: ADR 0001 (`org` names the tenant layer, `tenancy` is renamed, the end-user organizations are shelved), ADR 0007 (the tenant is derived from the pool row, still never a claim) and ADR 0008 (delegated administration extends to the tenant; quotas are the platform's and not delegated). It is accepted before the rename starts.

## Sequence

1. **Now, additive:** L0-15 (`validate --multi-pool` and `--mapping`, `FORCE`, repeatable `enable.sql`, the table list by installed schema area). It does not depend on tenants.
2. **ADR 0009 accepted.**
3. **v3 window:** the mechanical rename (`tenancy` → `org`, `AppMembership`) in its own commit; then the migration, `scope`, the RLS setting and the registry; then the tenant use cases (lifecycle, permissions, quotas, audit); then `EnsureRoot` and the bootstrap its consumers call (ADR 0010, no `ensure-admin` command); then the matrix rows; then identity-service.

## Open questions

Closed on 2026-10-29: where administrators sign in (a admin pool per tenant), whether the operator belongs to a seeded tenant (the root tenant), and where quotas live (structural ones in the library, set by the platform; the rest a consumer hook). Per-tenant auth policy stays out and remains the backlog item on per-pool or per-organization auth policy.

Answered by the owner on 2026-10-29:

1. **Names.** `TenantAdminPool` stays. `root` for the seeded rows (`RootTenant`, `RootPool`, `RootApp`), `system` for privileges, `Membership` unchanged. See *Names*.
2. **The `org` name.** Option (a): `org` with `Tenant` as its root entity; nothing is reserved for end-user organizations.
4. **Audit of platform actions.** Option B: recorded in the system's own pool **and** in the target tenant's admin pool.
5. **Default and root tenant.** Option (a): two distinct tenants, so a later expansion needs no migration.
6. **Deleting a tenant.** Option (a): refuse while it owns pools other than its admin pool, and delete the admin pool with it.
7. **Order.** L0-15 first, the tenant work in the v3 window.

3. **Suspending a tenant.** Option (C), decided 2026-10-29: pool-level suspension first (a timestamp and a reason on `user_pools`, checked in `CanEnter` at sign-in and refresh, credentials revoked in the same transaction), and a tenant's suspension is "suspend all its pools". Access tokens already issued end by their TTL. The pool-level piece is additive and does not need tenants.
