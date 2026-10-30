---
status: active
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, guides/row-level-security.md, designs/2026-10-28-tenant-isolation-threat-model.md, changes/2026-10-29-rls-platform-role-and-cost.md]
---

# The privilege model: root, system, platform and the database roles

Four words decide who may do what in this module, and they live in two different planes. [ADR 0009](../adr/0009-tenants-above-pools.md)
fixed the vocabulary (decision 5); this guide is the map: what each word names, where it is enforced, which connection runs
which operation, and what is **not** enforced yet. Read it before writing a permission check, a deployment check or a
migration with a trigger.

## The four words

| Word | What it is | Where it lives | What it guarantees | What it does not |
|---|---|---|---|---|
| **root** | A seeded, protected tenant: `RootTenantID`, `RootPool`, `RootApp` (`applications.is_root`) | Rows in `tenants`, `user_pools`, `applications` | It cannot be deleted or suspended (`ErrRootTenantProtected`), it is exempt from quotas, and its admin pool (`RootPool`, once `EnsureRoot` seeds it) is where operators sign in | Nothing at the database: it is not a role, a connection or a DSN |
| **system** | A permission prefix: `system:tenant:create\|delete\|suspend\|list\|quota` | The `org.Permission` catalog (`org/permission.go`) and the consumer's RBAC rows | What a root-tenant administrator **may do** | It does not survive a wrong connection: the same call on the application role is refused |
| **platform** | A Postgres role with `BYPASSRLS` — or a superuser — and its DSN | `pg_roles` and the deployment's configuration | Skipping every policy: cross-tenant reads and writes, retention, backfills | No identity, no tenant, no pool, no permissions of its own |
| **owner** | The role that owns the tables | `pg_class.relowner` | DDL (`ALTER TABLE`, `CREATE INDEX`) and `rls.Enable()` | Not even reads of other rows: `FORCE ROW LEVEL SECURITY` binds it too |
| **superuser** | The installation's role (`rolsuper`) | `pg_roles` | Everything, always, with no policy evaluated | Not a daily credential; `validate` refuses it as the application DSN |

Two rules follow and are easy to get wrong:

- `root` and `system` are **application** words: they answer *who authorizes*.
- `platform` is a **database** word: it answers *which connection executes*. It is not a third word for `root`.

## The two planes

| | Application plane | Database plane |
|---|---|---|
| Words | `root`, `system`, tenant, pool, permission | application role, platform role, owner, superuser |
| Enforced by | Go: `requirePlatform`, the consumer's permission check | Postgres: policies, `FORCE`, the guard triggers, grants |
| Identity | An account in `users`, with roles and permissions | A credential; the actor is not in the connection |
| Failure | `ErrPlatformOnly`, `ErrNotPermitted`, a hook refusal | `ErrPlatformRoleRequired`, a policy that matches no row, `insufficient_privilege` |

<!-- diagram: docs/diagrams/two-planes.mmd -->
```mermaid
flowchart LR
    subgraph go["Application plane: who authorizes"]
        op["Operator<br/>root tenant + system:*"]
        tadmin["Tenant administrator<br/>own tenant + pool:create ..."]
        svc["identity.Service<br/>requirePlatform, permissions"]
    end
    subgraph pg["Database plane: which connection executes"]
        app["Application role<br/>subject to every policy"]
        plat["Platform role<br/>BYPASSRLS"]
        owner["Owner<br/>DDL; FORCE binds it too"]
    end
    op --> svc
    tadmin --> svc
    svc -->|"request traffic<br/>app.pool_id + app.tenant_id"| app
    svc -->|"tenant lifecycle, suspension,<br/>retention, backfills"| plat
    app -->|"policies + guard triggers"| rows[(rows)]
    plat -->|"skips the policies"| rows
    owner -->|"migrate up, rls.Enable"| rows
```
<!-- /diagram -->

A deployment needs **both** planes to agree. An operator with `system:tenant:create` calling the service over the
application DSN is refused by the database; a platform DSN with no permission check can do anything the role can.

## The platform credential

- **One for the whole instance.** It sees every tenant and every pool. That is the opposite of isolation, and it is why
  ADR 0009 decision 7 says isolation is "against bugs, not against the operator", and why a customer that does not trust
  the operator needs its own instance.
- **It belongs to no tenant and no pool.** It has no `tenant_id`, no `pool_id`, no account and no permissions. A tenant
  never holds one: ADR 0009 decision 13 forbids a tenant — and a tenant administrator — from holding a database
  connection or a database role. Per-tenant scoping is `app.tenant_id` on the **application** role.
- **It is anonymous.** The audit actor is not on the context; the deployment supplies it with
  `identity.WithPoolAuditActor`. Without it, the event has no actor.
- **It acts *within* a tenant per operation.** The use case names the tenant (a parameter or the context), and the audit
  attributes the action: `tenant.*` goes to the root tenant's pool and to the target tenant's admin pool
  (ADR 0009 decision 10); `pool.suspend`/`pool.resume` go to the affected pool's own trail.
- **The name is the deployment's.** The library never looks for a role called `platform`; it checks the property
  (`rolsuper OR rolbypassrls`) on `current_user`. A role named `platform` without `BYPASSRLS` is not platform; a role
  named `acme_ops` with it is.
- **Recommended shape:** `NOLOGIN`, granted only what the jobs touch, reached with `SET ROLE` or a separate pool. A
  superuser also works, but it is a larger exception (it can also do DDL).

The only places a role **name** appears:

| Place | Who supplies it |
|---|---|
| `roles.AuditAppendOnly(appRole, platformRole)` | the deployment, to render the `GRANT`s |
| `identity validate --mapping --platform-dsn` (`IDENTITY_PLATFORM_DSN`) | the deployment, as a DSN |
| `internal/testhelper` (`rls_app`, `rls_platform`) | the tests only |

A convention (`identity_app` / `identity_platform`) is worth documenting in a deployment; a constant in the library would
be a promise nothing enforces.

## Which connection runs what

The same operation can be tenant work or platform work depending on the target. Split the row before naming a role.

| Operation | Authorizes (Go / process) | Connection | What enforces it |
|---|---|---|---|
| Read or write the data of one pool | the consumer's permission, plus the pool (and tenant) on the context | application | `pool_isolation` / `tenant_isolation` |
| Create, rename or delete a pool **of its own tenant** | `pool:create` / `pool:delete` (rename has no code yet) | application, with `app.tenant_id` | policy + the 048 guard (name and deletion) |
| **Suspend or resume** a pool, or change `allow_shared` | none in Go: platform work | **platform** | the 046 guard → `ErrPlatformRoleRequired` |
| Create, delete or suspend a tenant; set its ceilings | `system:tenant:*` + `ErrPlatformOnly` | **platform** | policy + the 049 guard |
| Create an application in its own tenant | `application:create` | application, with `app.tenant_id` | policy + quota |
| Create an application in another tenant, or move one | none in Go: platform work (`RepointApplication` is refused in multi-pool mode) | **platform** | policy + the 052 trigger (`ErrCrossTenantRepoint`) |
| Retention, global audit reads | the job | **platform** | `BYPASSRLS` |
| Backfill, `pg_dump`, restore | the job | **platform** (or `rls.Disable()`/`Enable()` around it) | `BYPASSRLS` |
| DDL, `migrate up`, `rls.Enable()` | none | **owner** | `FORCE` binds the owner |

Two details that bite:

- **Tenant-scoped administration needs the tenant on the context, not only the pool.** `CreatePool` and
  `CreateApplication` lock the tenant row; under the application role that `SELECT … FOR UPDATE` matches nothing unless
  `app.tenant_id` is set, and the call answers `ErrTenantNotFound` instead of a policy error. `Service.ScopePool` sets
  both (the pool and the tenant read from its row) and is the intended way in.
- **Suspension is not pool administration.** A tenant may rename or delete its pool (048 relaxes the guard for the
  tenant setting) but never suspend it: that stays with the platform, because a tenant must not lift its own
  suspension. The same reasoning is why the ceiling must stay with the platform.
- **A platform call must not carry a tenant other than the root.** `requirePlatform` reads the context, not a role, so
  `CreateTenant`, `DeleteTenant`, `SuspendTenant`, `ResumeTenant` and `SetTenantQuotas` answer `ErrPlatformOnly` when
  the context names another tenant — even if the connection is the platform one. A job that iterates tenants must call
  them with a tenant-less (or root) context and scope only its per-pool reads.

### A tenant-scoped write, step by step

A tenant administrator creating a pool is the case where the two planes meet: Go checks the permission, the database
bounds the rows, and both check the ceiling.

<!-- diagram: docs/diagrams/create-pool.mmd -->
```mermaid
sequenceDiagram
    autonumber
    participant C as Caller (tenant admin)
    participant S as org.Service
    participant P as org/postgres.Store
    participant DB as Postgres (application role)
    participant R as Policies and guards

    C->>S: CreatePool(ctx, code, name)
    S->>S: validate, TenantID = scope.Tenant(ctx)
    S->>P: CreatePool(ctx, pool)
    P->>DB: BEGIN + set_config(app.pool_id, app.tenant_id)
    P->>DB: SELECT … FROM tenants WHERE id = $1 FOR UPDATE
    DB->>R: tenant_isolation: id = app.tenant_id
    R-->>DB: the tenant's row, or none
    P->>DB: SELECT count(*) FROM user_pools WHERE tenant_id = $1
    alt at the ceiling
        P-->>S: ErrTenantQuotaExceeded
    else room
        P->>DB: INSERT INTO user_pools (id, code, name, tenant_id)
        DB->>R: pool_isolation WITH CHECK (id = app.pool_id OR tenant_id = app.tenant_id)
        DB->>R: user_pools_tenant_quota: lock, count, refuse past the ceiling
        R-->>DB: the row, or IDQ01
        P-->>S: Pool
    end
    S-->>C: Pool
```
<!-- /diagram -->

The service's count is the fast path; the trigger is the backstop for a writer that does not go through it (050). The
platform role skips both policies and the guard's role check, which is why the same call works for an operator and why
`validate` refuses an application DSN that could bypass them.

<!-- diagram: docs/diagrams/create-tenant.mmd -->
```mermaid
sequenceDiagram
    autonumber
    participant C as Operator
    participant S as org.Service
    participant P as org/postgres.Store
    participant DB as Postgres (platform role)

    C->>S: CreateTenant(ctx, Tenant{Code, Name, ceilings})
    S->>S: requirePlatform, ValidateTenantCode, defaults, uuid v7
    S->>P: CreateTenant(ctx, tenant)
    P->>DB: BEGIN
    P->>DB: INSERT INTO tenants (id, code, name, max_pools, max_applications)
    P->>DB: INSERT user_pools code-admin
    P->>DB: INSERT user_pools code-default
    P->>DB: INSERT applications code-console (admin pool)
    P->>DB: UPDATE tenants SET admin_pool_id, default_pool_id
    P->>DB: COMMIT
    P-->>S: Tenant
    S->>S: audit tenant.create in the root pool and the admin pool
    S-->>C: Tenant
```
<!-- /diagram -->

<!-- diagram: docs/diagrams/audit-routing.mmd -->
```mermaid
flowchart TD
    tenant["Platform action on a tenant"] --> root["RootPool trail<br/>the operator's own history"]
    tenant --> admin["TenantAdminPool trail<br/>the tenant sees what changed"]
    pool["Pool suspend or resume"] --> own["that pool's own trail"]
    request["Request events"] --> ctx["the pool of the context"]
```
<!-- /diagram -->

## What enforces each layer

1. **Policies** — `migrations/rls/enable.sql` enables and **forces** row-level security on the 20 tables of
   `rls.Core.Tables`, with `pool_isolation` (`pool_id = app.pool_id`) and `tenant_isolation` (`id = app.tenant_id`).
   `user_pools` is the only **isolation** policy that is not a single equality: `id = app.pool_id OR
   tenant_id = app.tenant_id` (`application_hosts` also carries `host_lookup`, a read-everything policy for the edge).
   An unset or empty setting matches no row and refuses an insert: the database fails closed.
2. **Guard triggers** — 046 (suspension, `allow_shared`), 047 (rename, delete), 048 (`tenant_id` never changes; the
   tenant setting may rename or delete its own pool), 049 (the `tenants` row: its identity, the ceilings, `code`, the
   deletion and the two pool columns; `name` stays writable for the tenant's own row, because the catalog grants
   `tenant:update`), 050 (the quota: a `BEFORE INSERT` on `user_pools` and on `applications` locks the tenant, counts and
   refuses past `max_pools`/`max_applications`, root exempt), 051 (`is_root` only for the platform and only in a pool of
   the root tenant; the audit trail append-only; a suspension reason that is not blank), 052 (a deleted pool, tenant or
   application never comes back, to **every** role; a tenant code has the 1-55 character shape its derived codes need;
   an application's `pool_id` moves only inside its tenant, `IDT01` → `ErrCrossTenantRepoint`). The role check reads
   `pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)`; the name is irrelevant, the property is not.
   052's guards do not read a role at all: no role resurrects a row, writes a tenant code out of shape, or moves an
   application across tenants.
3. **Error mapping** — the store turns SQLSTATE `42501` into `org.ErrPlatformRoleRequired` (`platformOrWrap`), so a
   caller can tell "you need the platform role" from "not found".
4. **Append-only audit** — the 051 trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events` to every role
   but a superuser or a `BYPASSRLS` one, so the trail holds even when a deployment skips the grants.
   `roles.AuditAppendOnly(appRole, platformRole)` is the second layer: it renders the `REVOKE`/`GRANT` that leaves the
   application role able to insert and read the trail. It is **opt-in and not applied by `migrate`**, but no longer the
   only protection.
5. **`identity validate --multi-pool`** — reads the catalog through the **application** DSN and fails closed:
   `rls-enabled`, `rls-forced`, `rls-policy`, `role-owner` (`pg_has_role`), `role-bypassrls` (a superuser or
   `BYPASSRLS` fails), `role-privilege` (`has_table_privilege`). `wiring` is skipped by the stock command, which composes
   no service.
6. **Stores** — `WithRowLevelSecurity()` adds `app.pool_id` and `app.tenant_id` to every call; the platform store is built
   **without** it. `WithRequiredPool()`/`RequireApplication()` are not roles: they make a missing context fail closed.
7. **Go** — `org.requirePlatform` refuses a tenant other than the root on the context (`ErrPlatformOnly`) for the tenant
   lifecycle and the ceilings. It is structural: `org` has no user store, so the permission check itself belongs to the
   consumer.

## The superuser

It has **no name in the model**, on purpose: it is the installation's role.

- Conventionally `postgres` in production; `testuser` in this repository's tests (`internal/testhelper/db.go`, which
  `pgtest` creates as the container's superuser).
- The library never names it: the guards see it as `rolsuper`, in the same branch as `rolbypassrls`.
- `validate --multi-pool` refuses it as the **application** DSN ("is a superuser, which skips every policy") but does not
  validate the platform DSN, so a deployment that uses it as its platform credential gets no warning.
- The guide recommends the smaller exception: a `BYPASSRLS` role with only the grants its jobs need.

`platform` is therefore a **capability** ("I may skip the policies"), and the superuser is one of the two ways to have
it.

## Verifying the pair

`identity validate --multi-pool --dsn <application> --platform-dsn <platform>` checks both credentials. Without
`--platform-dsn` the three platform lines are skipped, not failed, so an existing single-credential run keeps working.

| Check | What it proves |
|---|---|
| `role-bypassrls` | the application role is subject to the policies |
| `role-owner` | it does not own the tables, so `FORCE` is not bypassed by ownership |
| `role-privilege` | it can read every protected table, so the other checks mean something |
| `platform-role` | the platform role **does** bypass; one that does not is a retention job that deletes nothing and reports zero |
| `platform-separation` | the two roles are not the same and the application role does not inherit the platform one (`pg_has_role`), which would leave the isolation one `SET ROLE` away |
| `platform-privilege` | the platform role can `SELECT` from `tenants`, `user_pools` and `audit_events` and `DELETE` from the trail it prunes — `BYPASSRLS` skips the policies, not the grants |

A deployment that uses the superuser as its platform credential passes `platform-role` (a superuser bypasses) but
should prefer a `BYPASSRLS` role with only the grants its jobs need.

## Known gaps (2026-10-30)

| Gap | Effect | Where it would be fixed |
|---|---|---|
| `validate` cannot see the service graph | `wiring: skipped`; a non-strict store is only caught by `identity.New` at start-up | a `WiringInspector` implemented by the deployment |

## Pitfalls

- **`FORCE` binds the owner.** A data migration, a backfill, `pg_dump` or a restore run as a plain owner affects zero
  rows and reports success. Use the platform role, or `rls.Disable()` around it.
- **A policy that matches no row is not an error.** A retention job under the application role deletes nothing and
  returns 0; a permanent 0 is a misconfigured role, not an empty table.
- **"Not found", not "forbidden".** An application-role connection that asks for another tenant's row gets
  `ErrPoolNotFound`/`ErrApplicationNotFound`; only the guard triggers answer with a privilege error.
- **Uniqueness and foreign keys span tenants.** A collision or an FK probe against another tenant's row still reports a
  conflict, so an error can reveal that an id exists. The composite foreign keys keep a row from naming another
  tenant's parent; they do not hide the existence of the id.
- **A tenant-scoped connection administers its own pools.** Do not assume the application role cannot create, rename or
  delete a pool: it can, inside its tenant, and that is the delegated administration of ADR 0009. What it cannot do is
  suspend, open `allow_shared`, or change the tenant's ceilings.

## References

- [ADR 0009 — a tenant above the pool](../adr/0009-tenants-above-pools.md): the vocabulary (decision 5), the platform
  role and the policies (decision 8), quotas (9), audit (10) and the no-tenant-role rule (13).
- [Operating identity with row-level security](row-level-security.md): the two roles, what needs the platform role, how
  to turn the policies on, the cost and what is not covered.
- [The platform role is proved and documented](../changes/2026-10-29-rls-platform-role-and-cost.md): the tests behind
  the bypass role and the measured cost.
- [Tenant isolation: threat model and options](../designs/2026-10-28-tenant-isolation-threat-model.md): why the
  application role, the platform role and `FORCE` are the chosen shape.
