---
status: active
project: identity
date: 2026-10-29
related: [changes/2026-10-28-row-level-security.md, changes/2026-10-29-rls-platform-role-and-cost.md, designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md]
---

# Operating identity with row-level security

Row-level security (RLS) is the database half of tenant isolation: with the policies on, a connection that
does not carry the pool reads and writes no tenant row, whatever the query says. It is **opt-in** and off
unless a deployment turns it on. This guide is the operational half: which connection does what, how to turn
it on, what it costs and what it does not cover. [`changes/2026-10-28-row-level-security.md`](../changes/2026-10-28-row-level-security.md)
is the design of record.

## Two roles

A deployment needs two database roles. They are names you choose; nothing here creates them. The words that surround
them (`root`, `system`, `platform`, `owner`) and which connection runs which operation are in
[the privilege model](privilege-model.md).

| | Application role | Platform role |
|---|---|---|
| Policies | Subject to every policy | Skips them (`BYPASSRLS`) |
| Tables | `GRANT` on the tenant tables it uses | Everything, including `TRUNCATE` and `DELETE` |
| Pool on the context | **Required** | Not used |
| Stores | Built with `WithRowLevelSecurity()` | Built without it |
| Runs | every request | administration, retention, cross-pool jobs |

The application role must not be the table owner and must not have `BYPASSRLS`. `rls.Enable()` runs both
`ENABLE` and `FORCE ROW LEVEL SECURITY`, so the policies bind the owner too: a role that owns the tables and has
no `BYPASSRLS` is held to the same policy as the application (proved by `TestForce_bindsTheTableOwner`). A
superuser and a `BYPASSRLS` role still skip them, always. The SQL does not check roles; `identity validate
--multi-pool` does (see below).

### What FORCE changes for the owner

Before FORCE the owner read every row, which is what let migrations and backfills run as the owner. After it, an
owner with no `BYPASSRLS` that runs `UPDATE` or `DELETE` with no pool set matches zero rows and reports success.
DDL (`ALTER TABLE`, `CREATE INDEX`) is unaffected, so a schema migration still works; a **data** migration, a
backfill, `pg_dump` and a restore of the rows need a role that bypasses: run them as the platform role (or any
`BYPASSRLS` role), or run `rls.Disable()` around them and `rls.Enable()` after. A deployment that applied the old
ENABLE-only script and runs data migrations as a plain owner must switch that job to the platform role before it
applies the new script.

The platform role is the one documented bypass. A superuser works too, but a `BYPASSRLS` role with only the
grants it needs is a smaller exception; create it `NOLOGIN`, grant it what the jobs below touch, and let the
operator connect through it (`SET ROLE`, a separate pool, or a bastion).

### What needs the platform role

| Operation | API | Why |
|---|---|---|
| Apply migrations and the policies | `migrate.Up`, `rls.Enable()` | The owner creates policies and backfills |
| Create, rename or delete a pool | `org.CreatePool`, `RenamePool`, `DeletePool` | `user_pools` policy: a tenant sees only its own row; a trigger (migrations 046-047) also refuses a rename or a delete from a role that is neither a superuser nor `BYPASSRLS` (`ErrPlatformRoleRequired`) |
| Suspend or resume a pool | `org.SuspendPool`, `ResumePool` | Platform work: a trigger (migration 046) refuses the change from a role that is neither a superuser nor `BYPASSRLS`, and the store answers `ErrPlatformRoleRequired` ([pool suspension](../changes/2026-10-30-pool-suspension.md)). The same trigger guards the `allow_shared` ceiling |
| List or look up pools | `org.ListPools`, `GetPool`, `GetPoolByCode` | Same policy |
| Create an application in any pool, or move one | `org.CreateApplication`, `RepointApplication` | The application's `pool_id` must match the setting |
| Prune tokens and audit | `auth.TokenPruner.PruneTokens`, `PruneAudit` | The rows of every pool are invisible to a tenant |
| Read the whole audit trail | `ListAudit` per pool, or raw SQL as the platform role | `ListAudit` filters by the pool on the context |

Two consequences worth stating because both fail quietly:

- **A retention job run as the application role deletes nothing and reports zero.** A policy with no setting
  matches no row, so `DELETE` and `UPDATE` succeed with an affected count of 0. Watch the counts a prune
  returns; a permanent 0 is a misconfigured role, not an empty table.
- **Pools are administered only by the platform role.** An application-role connection cannot create a pool,
  move an application or read another pool's row; the stores answer "not found", not "forbidden".

Per-pool jobs are not in the table because they take the pool from the context and work under either role,
one call per pool: `LegacyDataReport`, `ReactivateExpired` (one `UPDATE` for the pool), `PasswordHashReport`
and the per-pool counts. A cross-pool report is a loop over `org.ListPools` with the platform role.

`auth_attempts` has no policy: its key is a hash that already carries the pool. The lockout counters are
therefore shared infrastructure, not tenant data.

## Turning it on

1. Run the migrations (`cmd/identity migrate up` or `migrate.Up`). Migration 031 adds `audit_events.pool_id`;
   032 and 033 make `users.email` `text`, kept lower case by a trigger.
2. Create the two roles and grant them: the application role on the tables it uses, the platform role with
   `BYPASSRLS` on the ones the jobs touch. `migrations/roles` renders the audit hardening:
   `roles.AuditAppendOnly(appRole, platformRole)` leaves the application able to insert and read audit events
   and not to change or remove them.
3. Apply `rls.Enable()` as the table owner after the schema is migrated. It is repeatable: each `CREATE POLICY` is
   preceded by `DROP POLICY IF EXISTS pool_isolation`, so running it again, or over a deployment that applied the
   old ENABLE-only script, converges to the new state (enabled, forced, one policy per table) without an error.
   `rls.Disable()` reverses it, including `FORCE`, and is safe when it was never applied. Nothing is versioned:
   the state is the Postgres catalog.
4. Build the five Postgres stores with `WithRowLevelSecurity()` (`user`, `auth`, `pat`, `org`,
   `serviceaccount`) and connect them with the application role.
5. Put the pool on every request context (`scope.WithPool`) before the first store call, and consider
   `WithRequiredPool()` on the user stores so a call without one fails instead of acting in the default pool.
6. Check the deployment: `identity validate --multi-pool --dsn <application role DSN>` (see below), and a query
   on `users` through the application role with `app.pool_id` unset must return no rows while every pool sees
   its own.

The stores set `app.pool_id` with `set_config(..., true)` — transaction-local, so a pooled connection carries
nothing to the next request. Outside a transaction the `set_config` and the statement travel in one batch and
one round trip (`pgkit.ContextDB`, `pgkit` v0.11.0).

Every tenant table compares a column of its own — `pool_id`, or `id` on `user_pools` — so no policy runs a
subquery. The child rows copy their parent's pool (migrations 035–039) and a composite foreign key keeps the copy
equal to it, which also means a row can never name another tenant's user, application, role or permission.

The tenant tables follow the same shape, with `tenant_id` on the pool and the pool copied onto every child:

<!-- diagram: docs/diagrams/tenant-er.mmd -->
```mermaid
erDiagram
    TENANTS {
        uuid id PK
        text code
        uuid admin_pool_id FK
        uuid default_pool_id FK
        int max_pools
        int max_applications
    }
    USER_POOLS {
        uuid id PK
        uuid tenant_id FK
        text code
        timestamptz suspended_at
    }
    APPLICATIONS {
        uuid id PK
        uuid pool_id FK
        text code
        bool is_root
    }
    APPLICATION_HOSTS {
        text host PK
        uuid app_id FK
        uuid pool_id FK
    }

    TENANTS ||--o{ USER_POOLS : "tenant_id"
    TENANTS |o--o| USER_POOLS : "admin_pool_id + id"
    TENANTS |o--o| USER_POOLS : "default_pool_id + id"
    USER_POOLS ||--o{ APPLICATIONS : "pool_id"
    APPLICATIONS ||--o{ APPLICATION_HOSTS : "app_id + pool_id"
    USER_POOLS ||--o{ APPLICATION_HOSTS : "pool_id copied"
```
<!-- /diagram -->

`(admin_pool_id, id)` and `(default_pool_id, id)` are composite foreign keys into `user_pools (id, tenant_id)`, so a
tenant can only name a pool of its own; `applications.pool_id` and `application_hosts.pool_id` are pinned the same way.
That is why every policy is an equality on the row's own column and none needs a subquery, and why an insert naming
another tenant's parent fails on the foreign key, not on the policy.

## Tenants: the second setting

With the tenant layer ([ADR 0009](../adr/0009-tenants-above-pools.md)) the stores also set `app.tenant_id` when the context carries a tenant (`scope.WithTenant`). `tenants` is reached only through it. `user_pools` is reached through the pool setting (its own row) or the tenant setting (every pool of that tenant): `pool_isolation` is `id = pool OR tenant_id = tenant`, the only policy that is not a single equality. There is no default tenant on the context, so a call with only a pool reads its own pool and no tenant. Re-apply `rls.Enable()` after upgrading; `validate --multi-pool` reports a database that still has the older policies.

<!-- diagram: docs/diagrams/suspension-state.mmd -->
```mermaid
stateDiagram-v2
    [*] --> live
    live --> suspended: SuspendPool / SuspendTenant (reason)
    suspended --> live: ResumePool / ResumeTenant
    note right of suspended
        The credentials of the pool are revoked in the same flow.
        Access tokens already issued end by their TTL.
        A tenant suspension and resume are one statement.
    end note
```
<!-- /diagram -->

## Checking a deployment: `identity validate`

`identity validate --multi-pool` reads the Postgres catalog through the connecting role (pass the **application
role's** DSN) and fails closed. It reports, per table, what `pg_class.relrowsecurity` and `relforcerowsecurity`
say, what `pg_policies` holds, and what the role is:

| Check | Fails when |
|---|---|
| `rls-enabled`, `rls-forced` | a protected table does not exist, is not enabled, or is enabled but not forced |
| `rls-policy` | a table has no `pool_isolation` policy, has one that is not the expected shape (a policy of that name that is not the pool equality), or has any other policy (a permissive one would widen it), except one an area declares on purpose (`host_lookup` on `application_hosts`) |
| `role-owner` | the connecting role owns, or inherits the privileges of the owner of, a protected table (`pg_has_role`) |
| `role-bypassrls` | the role is a superuser or has `BYPASSRLS` |
| `role-privilege` | the role has no `SELECT` on a protected table (`has_table_privilege`), so the other results mean nothing |
| `wiring` | the service graph reports a store that does not require the pool or an issuer that does not require the application |

The protected tables come from the installed schema **areas**, not a fixed number: the core, plus every opt-in
slice whose version table `identity_<name>_schema_version` exists. An area whose version table is absent is not
checked. The checks that need the service graph (the last row) cannot be read from outside the process; see the
change note.

A single-pool instance is not flagged when its wiring is inspected: a `WiringInspector` that reports
`MultiPool` off makes the command print `skipped: single-pool instance` and pass. The stock command inspects
nothing, so its database checks always run; pass `--multi-pool` only for a multi-pool instance.

### `application_hosts` is readable by every role

The edge resolves a host before it knows the pool, so `application_hosts` carries a second policy,
`host_lookup FOR SELECT USING (true)`. Every role reads every host row (host, application id, pool id);
writing stays pool-scoped through `pool_isolation`. See the
[change note](../changes/2026-10-29-application-hosts.md).

### The policy name is shared

`enable.sql` drops `pool_isolation` on each table before it creates it. A hand-written policy that carries that
name on a protected table is therefore **replaced**, not kept. `validate` reports a policy of that name that
differs from the expected one, so run it before the first `Enable` over a database whose policies someone wrote
by hand; give a policy of your own a different name. Keep in mind that policies are permissive and combine with
`OR`: a second policy on the same table can open what `pool_isolation` closes, which is why `rls-policy` also
flags extra policies.

## Declaring the host map: `identity validate --mapping`

The S1 host map is static, so a mistake in it is a wrong application in a pool. `--mapping` checks the file
against the `applications` rows using the **platform role** (`--platform-dsn`): each host's application must
exist, be live, and have the declared id, code and pool. Format and examples are in the
[change note](../changes/2026-10-29-deploy-gates.md).

## What it costs

From `IDENTITY_RLS_MEASURE=1 go test -run 'TestMeasure$' -v ./migrations/rls/` on 2026-10-29: 40,000 users
(20,000 per pool), 120,000 refresh tokens, 80,000 access tokens, 3,000 sequential calls per cell on a local
container. The absolute numbers move between runs; the comparison is what counts.

| Statement | No policies | Policies on |
|---|---|---|
| users by email + pool | 62 µs | 46 µs |
| users by id + pool | 61 µs | 46 µs |
| refresh token by hash | 74 µs | 77 µs |
| access token is active | 66 µs | 56 µs |
| sessions of a user | 63 µs | 75 µs |
| update user name by id + pool | 41 µs | 88 µs |
| users search by prefix (`ILIKE`) | 5,899 µs | 6,000 µs |

(p50.) The parameter rides in the same round trip as the statement, so its cost is a few microseconds (the
first run measured ~3 µs, and this one's noise swamps it); the single-row update is the one that roughly
doubles, because the policy is evaluated on the row it writes and checked on the result. The prefix search is
slow with or without the policies: no index serves `ILIKE`, so it scans the pool's users and stops at the limit,
and the policy adds nothing measurable on top. Compare it with the exact lookup, which is 46 µs.

This table predates migrations 038–039. Until then the ten tables that reached their pool through a parent paid a
primary-key probe per row (`+10` to `+20 µs`, measured); every policy is an equality now, so that probe is gone.
On this host the wall-clock difference sits inside the noise between runs, so it is not claimed here: the plan
changed, the numbers barely do.

Not measured: a database larger than memory, and the memory adapters (they mirror the Go-side rules, not the
policies). Under 16 concurrent clients on the same run, throughput held within the noise (users by id 80k →
78k calls/s, refresh 51k → 52k) except on the write, which halves as it does one call at a time, and on the
prefix search, which was already CPU-bound at ~1,200 calls/s either way: a policy adds work and no lock.

## What is not covered

- **Lookups by a secret before the pool is known** — refresh tokens, personal access tokens, one-time tokens
  and usernameless passkey credentials are found by hash or credential id, and the pool comes out of the row.
  With the policies on, the pool must already be on the context: the application or the host has to decide it
  before the lookup, or a narrow `SECURITY DEFINER` function has to resolve it. The recommendation is the
  former; see [secret lookups and the pool](../designs/2026-10-29-secret-lookups-and-the-pool.md) and the
  [rollout plan](../plans/2026-10-28-tenant-isolation-rollout.md), phase C2.
- **The code-level filters in `pat`, `serviceaccount` and `org` are there** (migrations 034–037 and
  [the change note](../changes/2026-10-29-child-rows-carry-their-pool.md)): those stores filter by the pool on
  the context whether or not the policies are on, so the policies are their backstop. `auth` is the exception:
  its isolation lives in the use case (`userInScope`, the pooled sessions and audit) and its store ports do not
  carry the pool, so there the policies are the wall — though its rows do carry the column
  ([migrations 038–039](../changes/2026-10-29-every-tenant-row-carries-its-pool.md)).
- **Unique indexes and foreign keys span pools.** A collision with another pool's row still reports a
  conflict, and an insert naming another pool's id can reveal that it exists.
