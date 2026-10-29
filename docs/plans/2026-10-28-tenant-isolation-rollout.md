---
status: draft
project: identity
date: 2026-10-28
related: [designs/2026-10-28-tenant-isolation-threat-model.md, adr/0006-transaction-port-for-use-cases.md, backlog/identity.md]
---

# Tenant isolation rollout

## Scope

In: closing the findings of the [threat model](../designs/2026-10-28-tenant-isolation-threat-model.md) in three
steps (A in code, C row-level security, B roles per slice) and the audit and lockout gaps. Out: a database per pool
(D), which waits for a contract that requires it.

## Phases

1. **A1, isolation suite (done):** for each store, two pools, every id
   read, list, count and write proven not to cross. `OtherPoolIsolation` runs in `user/storetest`, `pat/storetest` and
   `tenancy/storetest` (both adapters) and as its own test in `serviceaccount/postgres`; `auth` keeps its isolation in
   the use case, so its store suite does not carry the case.
2. **A2, pool on every by-id statement** (`feat!`, done for `user` in ae3311d): `AND pool_id` on `FindUserByID`,
   `FindUsersByIDs` and the thirteen user writes, mirrored in the memory adapter; audit the consumers that cross pools by
   id first; note it in `docs/guides/upgrading-consumers.md`.
3. **A3, fail closed (done):** `scope.RequirePool`, `scope.ErrNoPool` and a `WithRequiredPool()` store
   option instead of `Config.MultiPool` (see the change note); pool in the lockout and step-up keys (done, default pool
   keeps its keys). The `pat`, `serviceaccount` and `tenancy` stores have the option since migrations 034-037; `auth`
   depends on the use case and has none.
4. **A4, audit (done, migration 031):** nullable `pool_id` on `audit_events` and a pool filter in `ListAuditEvents`.
   `auth_attempts` needs no column: its key already carries the pool (A3). Whether tenant admins read audit through
   identity is still open; a platform-wide reader is not added.
5. **ADR 0006 accepted (2026-10-28); `pgkit` mechanism written** (`WithTx`, `TxFromContext`, `DBTX`, `ContextDB`,
   `Transactor`, commits 29dedf6 and 568caaf in `pgkit`, unreleased). `pgkit` v0.10.0 is tagged and pushed, and the five Postgres adapters are built over `ContextDB`. Next: `Deps.Transactor`
   and the `set_config` step. Prerequisite of C and B.
6. **C1, `pool_id` on the child rows (done for the three stores, migrations 034-037):** forward-only migrations adding `pool_id` to
   `personal_access_tokens`, `service_accounts` and `app_memberships`, backfill from the parent, unique `(id, pool_id)` on
   the parents, composite foreign keys; the policies on those tables compare their own column. `auth`'s tables stay
   parent-asking: its isolation is in the use case.
7. **C2, secret lookups (open):** decide for each of refresh, personal access, one-time and passkey tokens whether the pool
   is known before the lookup or a `SECURITY DEFINER` function resolves it. The
   [secret-lookups design](../designs/2026-10-29-secret-lookups-and-the-pool.md) inventories the flows and recommends
   resolving the tenant from the application or host first, with the `SECURITY DEFINER` lookup in reserve.
8. **C3, policies behind an opt-in (done, `migrations/rls`):** `ENABLE`/`FORCE ROW LEVEL SECURITY` and the `USING`/`WITH CHECK` policies in
   an optional migration set, the platform role with `BYPASSRLS`, `set_config` in the transactor, the counter for
   transactions without the setting.
9. **C4, measure (done):** the parent probe is cheap; the email lookup was not until `users.email` became `text`
   (migrations 032 and 033), and the three child tables no longer probe at all.
   decide whether it is on by default.
10. **E, append-only audit (done, `migrations/roles`):** the application role gets only `INSERT` and `SELECT` on `audit_events`; `UPDATE` and
    `DELETE` (pruning) go to the platform role, so injected SQL cannot rewrite history. A `GRANT` in the optional role
    migrations, with an integration test.
11. **B, roles per slice (optional):** `NOLOGIN` roles with grants only on their slice, switched with
    `SET LOCAL ROLE` in the transaction; only if a review asks for slice separation in the database.

## Exit criteria

- [x] The isolation suite passes for the stores that implement it (`user`, `pat`, `tenancy` on both adapters;
      `serviceaccount` on Postgres); `auth` is scoped in the use case, not the store.
- [x] Every id read and write in `user` carries the pool; the upgrade guide names the change.
- [x] A multi-pool deployment errors on an unscoped call instead of using the default pool: `WithRequiredPool()` is on
      the `user`, `pat`, `serviceaccount` and `tenancy` stores.
- [x] With RLS enabled, a connection with no `app.pool_id` or another pool's value reads and writes no row of a
      tenant table, proved by an integration test per table group and per store.
- [ ] The platform jobs (`LegacyDataReport`, sweeps, pruning, `migrate`) run under the bypass role and pass: pool
      administration does (`TestRowLevelSecurity_PlatformRoleAdministersPools`) and pruning audit does
      (`AuditAppendOnly`); token pruning is not exercised under each role.
- [x] The application role cannot `UPDATE` or `DELETE` an audit row, proved by an integration test.
- [x] RLS overhead on the hot lookups is measured and recorded (`TestMeasure`, also the `ILIKE` search, a write, and a
      16-client pass: throughput holds, the write halves).
