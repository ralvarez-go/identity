---
status: draft
project: identity
date: 2026-10-28
related: [backlog/identity.md, adr/0006-transaction-port-for-use-cases.md, designs/2026-10-10-app-scoped-rbac-hybrid.md]
---

# Tenant isolation between pools: threat model and options

## Scope

A *pool* (`user_pools`) is the tenant boundary: its users, their credentials and sessions, and the applications
that sign them in. This design asks one question: **if one query or one call site forgets the pool, what leaks, and
what would stop it?** It covers every slice, not only `tenancy`, because `tenancy` defines pools but the other slices
must respect them. It is a decision document: nothing here changes code yet.

## What is true today

Isolation is application code (`scope.Pool(ctx)`, `identity/scope`) plus foreign keys, over one shared database and
one database role. Tables reach a pool in three ways:

| Reach | Tables |
|---|---|
| Own `pool_id` column | `users`, `accounts`, `applications` |
| Through `app_id` → `applications.pool_id` | `roles`, `permissions`, `app_memberships`, `service_accounts` |
| Through `user_id` → `users.pool_id` | `access_tokens`, `refresh_tokens`, `one_time_tokens`, `backup_codes`, `webauthn_credentials`, `personal_access_tokens`, `trusted_devices`, `user_roles` |
| **No link to a pool** | `auth_attempts`, `audit_events` |

Of the 114 sqlc queries, 23 mention `pool_id`, some only as a selected column. The user store filters the email and
list reads by pool (`find_user_by_email`, `list_users`, `count_users`…), but **every read and write by id does not**:
`find_user_by_id` and `find_users_by_ids` select the column without filtering on it, and the thirteen writes
(`set_user_status`, `update_user`, `set_user_password_hash` and ten more) trust that the caller reached the id through
a pool-scoped read. `user.RecordReader.FindByID` is documented as "by primary key", so this is the contract, not a slip. `auth.userLookup.FindByID` already
re-checks the pool after a by-id read, which shows the hazard is known and handled by hand, one call site at a time.

## Assets and attackers

Assets: credentials and TOTP/backup material, sessions and tokens, the user list and its emails, audit history, the
roles that grant access.

Attackers, in the order that matters:

1. **A bug in this module or in a consumer** (a new query without a pool filter, a handler that builds a context
   without `scope.WithPool`). Most likely; no malice needed.
2. **A tenant admin or user probing across pools** with an id learned from a log, an audit row or an email.
3. **Someone holding the application's database credentials** (leaked DSN, SQL injection elsewhere in the process).
4. **A compliance reviewer**, who does not ask whether a bug exists but whether the *design* makes one impossible.

Out of scope: a compromised host, a malicious operator with `superuser`, side channels below the SQL layer.

## Findings

**F1. `scope.Pool` fails open.** With no pool on the context it returns `DefaultPoolID`. A forgotten
`scope.WithPool` does not error; it silently acts in the default pool. For a multi-pool deployment that is a wrong-tenant
read or write instead of a refusal. *Severity: high for multi-pool, none for single-pool.*

**F2. Reads and writes by id are not pool-scoped.** `FindUserByID`, `FindUsersByIDs` and thirteen `UPDATE users … WHERE id = $1`. Ids are
UUIDv7 (not guessable), but they appear in audit rows, logs and API responses, so "an id from another pool" is a
realistic input. Every `user.Service` method (`GetByID`, `Suspend`, `SetPasswordHash`…) starts with `FindByID`, so a call scoped to pool A can read and change a user of pool B. Confirmed by the new `OtherPoolIsolation` case, which fails on both adapters. *Severity: high for multi-pool.*

**F3. `audit_events` has no pool.** One table, no tenant column, and `ListAuditEvents` filters only by actor, action
and time. A pool admin who is allowed to read audit sees every pool's events, including failed-login emails in
`detail`. *Severity: high if audit is exposed to tenant admins; low if only the platform operator reads it.*

**F4. `auth_attempts` and the lockout keys are not pool-keyed.** `login:<email>|<ip>` and `stepup:<email>` carry no
pool, so the same address in two pools shares one counter: failures in pool A can lock the same address out of pool B.
That is cross-tenant interference, not disclosure (the flow limiter and the email-code key already include the pool).
*Severity: low–medium.*

**F5. One database role.** The application role holds grants on every table. The codegen boundary (per-slice sqlc
lists, `internal/archtest`) is a convention at build time; the database would accept any query from any slice, and an
injected statement can read every pool. *Severity: medium (depends on attacker 3).*

**F6. Memory adapters mirror the filters, not the guarantee.** The in-memory stores scope by pool in Go, which the
conformance suites check, so tests would catch a missing filter only if a case exists for it.

## Options

Each option closes different findings. They stack; none is a prerequisite for the previous one except where noted.

### A. Fail closed in code (closes F1, narrows F2, F4)

- `scope.Pool` keeps its signature for compatibility, but a new `scope.RequirePool(ctx) (string, error)` errors when
  no pool is set, and the pooled stores use it. A deployment declares `Config.MultiPool bool`; when true, an unscoped
  call returns `scope.ErrNoPool` instead of the default. Single-pool consumers see no change.
- Add `AND pool_id = $n` to the thirteen by-id user writes (affected rows = 0 → `ErrNotFound`, same as today for a
  missing id). Add the pool to the lockout and step-up keys under a key-version bump (`login:v2:`), accepting that
  counters reset once at deploy.
- Add an **isolation conformance suite** to `storetest`: for each store, two pools, and for every method that takes an
  id or returns a list, prove the other pool's row is neither read, changed nor counted. Both adapters run it, so a new
  query without a filter fails a test.
- Cost: low; additive except `MultiPool`. Residual risk: still application code.

### B. A database role per slice (closes F5; no effect on F1–F4)

- One `NOLOGIN` role per slice with `GRANT` only on its tables, in a new optional migration set
  (`migrations/roles/`, not part of the numbered sequence, so single-database consumers are unaffected).
- Connection model, decided first: **`SET LOCAL ROLE` per transaction** (one pool of connections, the transaction
  switches role) over **a pool per slice** (more connections, five DSNs for consumers to wire). `SET LOCAL ROLE` needs
  the transaction in the context, so it rides on the transaction port ([ADR 0006](../adr/0006-transaction-port-for-use-cases.md),
  still `proposed`).
- Cross-slice needs already crossing tables (`auth` joins `users`) get an explicit `SELECT` grant, which makes the
  existing exception list visible in the database too.
- Cost: medium; it is plumbing plus an integration test that the `pat` role cannot read `users`.

### C. Row-level security by pool (closes F2, F3, F4 at the database; backstops F1)

- Enable RLS on `users`, `accounts`, `applications`, and on the tables that reach a pool through a parent, add a
  denormalised `pool_id` (maintained by a trigger or set in the insert) so the policy is a simple equality, not a join:
  `USING (pool_id = current_setting('app.pool_id', true)::uuid)`.
- The transaction sets `SELECT set_config('app.pool_id', $1, true)` first (transaction-local, so it cannot leak through
  the connection pool). Without the setting the policy yields no rows: **the database fails closed even when F1 does not**.
- `audit_events` gains a nullable `pool_id` (null = platform-level event) with a policy that shows a tenant only its own.
- Platform jobs that legitimately span pools (`LegacyDataReport`, sweeps, `migrate`) use a role with `BYPASSRLS`, the
  one place that bypass is documented.
- Costs to measure before committing: planner behaviour with the policy on the hot paths (`find_user_by_email`, token
  lookup), the denormalised column on ~10 tables (a forward-only migration and a backfill), and that **every** pooled
  connection use goes through a transaction (a bare `pool.Exec` has no setting and returns nothing). Needs ADR 0006.
- Residual risk: a role with `BYPASSRLS` or a superuser connection skips it; the table owner skips it unless
  `FORCE ROW LEVEL SECURITY`.

### D. A database per pool (only if compliance demands physical separation)

- Strongest: no shared tables, per-tenant backup/restore, per-tenant encryption keys. Needs a pool→DSN resolver,
  migrations run N times (the `migrate` command would take a list), connection-count growth, and `LegacyDataReport`
  per database. Cross-pool features (`accounts` linking by subject, platform admin) become fan-out.
- Not recommended unless a customer contract requires it; C gives most of the assurance for a fraction of the cost.

## Row-level security in detail (option C)

### Mechanism

- Each tenant table enables `ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` (so the table owner is not exempt),
  with one policy for `USING` (reads, updates, deletes) and `WITH CHECK` (inserts and updates), both
  `pool_id = nullif(current_setting('app.pool_id', true), '')::uuid`. Unset or empty yields no rows.
- The store opens a transaction for every call and runs `SELECT set_config('app.pool_id', $1, true)` first, from
  `scope.Pool(ctx)`. The third argument makes it transaction-local, so a pooled connection carries nothing to the next
  request. Callers pass nothing: the setting is the store's job, behind the transaction port of
  [ADR 0006](../adr/0006-transaction-port-for-use-cases.md).
- The `set_config` travels in the same round trip as the first statement (a pgx batch), so the cost is parsing, not
  latency; measure it on `find_user_by_email` and the token lookups before enabling it by default.
- Two database roles: the application role (subject to RLS) and a platform role with `BYPASSRLS` for the work that
  spans pools. The bypass is the single documented exception.
- Denormalised `pool_id` on every child table, pinned to its parent with a composite foreign key such as
  `(user_id, pool_id) REFERENCES users (id, pool_id)`, so a child can never name a different pool than its parent.
  This needs a unique `(id, pool_id)` on the parent, a forward-only migration and a backfill from the parent.
- A counter for pooled transactions that start without the setting: an unset setting looks like "not found" and would
  otherwise hide a missing `set_config`.

### Which tables

| Group | Tables | Policy |
|---|---|---|
| Own `pool_id` today | `users`, `accounts`, `applications` | equality on `pool_id` |
| Reach a pool through `app_id` | `roles`, `permissions`, `role_permissions`, `app_memberships`, `service_accounts` | add `pool_id`, equality |
| Reach a pool through `user_id` | `access_tokens`, `refresh_tokens`, `one_time_tokens`, `backup_codes`, `webauthn_credentials`, `personal_access_tokens`, `trusted_devices`, `user_roles` | add `pool_id`, equality |
| No pool today | `audit_events` | nullable `pool_id`; a tenant sees its own rows, `NULL` rows (platform events) only through the platform role |
| No pool today | `auth_attempts` | add `pool_id` and key the row by pool and hash, or keep it pool-agnostic and put the pool in the key (Option A) |
| The pool table itself | `user_pools` | `id = app.pool_id`, so a tenant sees only its own row |

### Operations that do not fit

1. **Lookups by a secret before the pool is known.** Refresh token, personal access token, one-time token and
   usernameless passkey credential are found by hash or credential id, and the pool comes out of that row. With RLS on,
   such a lookup returns nothing unless the pool was already set. Either the application or host determines the pool
   *before* the lookup (clean, but the consumer's middleware decides it), or a narrow `SECURITY DEFINER` function does
   only that lookup and returns the pool. Each flow needs its own decision; this is the delicate part of C.
2. **Cross-pool platform work.** `LegacyDataReport`, `ReactivateExpired`, token and audit pruning, `migrate`, and
   `tenancy` administration (create and list pools) run as the platform role.
3. **Foreign keys.** FK checks ignore RLS, so an insert naming another pool's id can reveal that it exists through
   the error. Review the messages returned, and prefer the composite FK above, which fails on pool mismatch.
4. **Unique indexes.** Uniqueness spans all rows, so an insert in pool A that collides with pool B's row reports a
   conflict. Today's per-pool uniqueness (`users (pool_id, email)`, `roles (app_id, code)`) already keys on the pool,
   so check each remaining unique index for the same property.

### Relation between the options

- **A before C.** A puts the pool on every call and every by-id statement. C needs the same value at the transaction
  boundary. A's isolation suite is the proof that C works, and without A, C would turn forgotten filters into silent
  "not found" instead of fixing them.
- **C does not require B.** C bounds a leak by tenant. B bounds it by slice (a statement from `pat` reading `users`),
  a different axis. Do B only if a review asks for slice separation in the database; it shares C's prerequisite (the
  transaction in the context), so it is cheap to add after C and not before.
- **D** stays out unless a contract names physical separation.

## Recommendation

1. **Do A now.** It is additive, closes the likeliest failure (F1, F2), and the isolation conformance suite turns the
   guarantee into something CI enforces. Nothing in A depends on an open ADR.
2. **Accept ADR 0006, then do C.** RLS is the one measure that survives attacker 1 *and* attacker 3 and reads
   cleanly in a compliance review. It and B share the same prerequisite (the transaction in the context), so B should
   ship with it or right after, not before.
3. **Hold D** until a named customer requires it.
4. F3 (audit) is decided separately: if tenant admins never read audit through identity, the minimal fix is to document
   that the table is platform-only and add the nullable `pool_id` anyway for C.

## Verification plan

- Isolation conformance suite (A) in `user/storetest`, `auth/storetest`, `pat/storetest`, `tenancy/storetest`, run by
  both adapters.
- For B and C: a Postgres integration test that connects as the slice role, or with `app.pool_id` for pool A, and
  asserts that selects and updates on pool B's rows return nothing, and that an unset setting returns nothing.
- Benchmark `find_user_by_email` and the token lookup with RLS on and off, on the pooled connections, before enabling
  RLS by default.

## Risks

- A key-version bump for lockout resets counters once — acceptable; document it in the upgrade guide.
- Denormalising `pool_id` can drift from the parent — a `CHECK`/trigger or a composite FK `(user_id, pool_id)` pins it.
- RLS errors look like "not found", which can hide a missing `set_config` — log a counter when a pooled transaction
  starts without the setting.
- `FORCE ROW LEVEL SECURITY` and `BYPASSRLS` roles are easy to misconfigure — ship the role DDL and test it, do not
  leave it to each consumer.

## Open questions

- **Decided scope for A (pending the owner):** filter reads and writes by id on the pool, always, with `NotFound` on a
  mismatch and no flag; a consumer that must act across pools sets `scope.WithPool` to the user's pool. This changes the
  documented "by primary key" contract of `user.RecordReader.FindByID` and ships as `feat!` with a note in the upgrade
  guide. Consumers that cross pools by id are not yet audited.

- Do tenant admins read audit through identity, or only the platform operator? (decides F3.)
- Is there a customer or contract that names physical separation? (decides D.)
- Do any consumers run several pools in one deployment today, or is every deployment single-pool? (decides how
  urgent A's `MultiPool` is.)
