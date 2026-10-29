---
status: done
project: identity
date: 2026-10-28
related: [designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md, adr/0006-transaction-port-for-use-cases.md]
---

# Row-level security by pool (opt-in)

## Why

Phase A makes the code carry the pool on every call, but a query that forgets it is still a cross-tenant read. Row-level
security makes the database refuse it: [option C](../designs/2026-10-28-tenant-isolation-threat-model.md).

## What changed

- `migrations/rls`: `Enable()` and `Disable()` return the SQL (embedded; not applied by `identity/migrate`, because it
  needs a connecting role that is not the table owner). 18 tables get a `pool_isolation` policy with `USING` and
  `WITH CHECK`. Tables with a pool column compare it to
  `nullif(current_setting('app.pool_id', true), '')::uuid`; the others ask their parent.
- `scope.PoolSetting` and `scope.PoolSettingName`.
- `WithRowLevelSecurity()` on the five Postgres `NewStore`s: the queries go through `pgkit.NewContextDB(pool, scope.PoolSetting)`
  and the transactors through `pgkit.NewTransactor(pool, scope.PoolSetting)`, so the parameter is set, local to the
  transaction, before every statement. Outside a transaction `pgkit` sends the `set_config` and the statement in one
  batch, an implicit transaction and one round trip.

## Deviation from the design

The design proposed copying `pool_id` to every child table (with composite foreign keys) so each policy would be a plain
equality. That is not needed: a policy that asks the parent (`EXISTS (SELECT 1 FROM users u WHERE u.id = user_id)`) is
already filtered, because the subquery runs under the parent's own policy. It adds one primary-key probe per row and
needs no new column, trigger or sqlc change. Denormalising stays the fallback if the measurement (phase C4) shows the
probe is costly.

## Platform operations

An application role under these policies cannot create a pool, move an application to another pool, list every pool,
or run a job across pools (`LegacyDataReport`, `ReactivateExpired`, token and audit pruning): they need a connection
that bypasses (the table owner without `FORCE`, a superuser, or a `BYPASSRLS` role). The `auth_attempts` table has no
policy: its key is hashed and already carries the pool.

## Not done

- Measuring the cost on the hot lookups (phase C4); no number is claimed.
- The lookups by secret before the pool is known (refresh, personal access and one-time tokens, passkey): with the
  policies on, the pool must be on the context first, which `identitygin` and consumers decide from the host or the
  application; nothing here resolves it.
- The `auth`, `pat`, `tenancy` and `serviceaccount` stores are covered by the table-level test and by the shared
  policies, but only the `user` store has an end-to-end test under the restricted role.

## Tests

`migrations/rls`: for the 18 tables, the rows visible to the default pool plus those visible to a second pool equal
the total, nothing is visible with the parameter unset, pool B sees exactly its own rows, and an insert for another pool
is refused. `user/postgres`: the store, connected as a restricted role, saves and reads in its pool, gets `ErrNotFound`
from another, and a raw query from another pool or with no pool sees nothing; a store without the option is refused.
