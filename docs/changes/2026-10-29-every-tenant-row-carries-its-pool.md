---
status: done
project: identity
date: 2026-10-29
related: [changes/2026-10-29-child-rows-carry-their-pool.md, changes/2026-10-28-row-level-security.md, designs/2026-10-28-tenant-isolation-threat-model.md, guides/row-level-security.md]
---

# Every tenant row carries its pool

## Why

[The first half](../changes/2026-10-29-child-rows-carry-their-pool.md) gave `pool_id` to the personal access
tokens, the service accounts and the memberships. The other ten tenant tables still reached their pool through
a parent, so their policies were a subquery — `access_tokens`, the one checked on **every authenticated
request**, probed `users` on each check — and two of them had no composite link to their parents at all
(`user_roles`, `role_permissions`), which meant the schema did not stop a role of one application being paired
with another application's permission or granted to a user of another pool; only the policy refused it, and only
for a tenant connection.

## What changed

- **Migration 038** adds `pool_id` to the six tables that hang from a user (`access_tokens`, `refresh_tokens`,
  `one_time_tokens`, `backup_codes`, `webauthn_credentials`, `trusted_devices`), backfills it and pins it with
  `(user_id, pool_id) → users (id, pool_id)`. Four of them had no foreign key to `users` at all, so an orphan row
  is now impossible too; the migration refuses to run if one exists. `trusted_devices` keeps `ON DELETE CASCADE`,
  as its existing key has it.
- **Migration 039** does the same for the RBAC tables: `roles` and `permissions` copy their application's pool,
  `role_permissions` is pinned to both ends, and `user_roles` to the role and the user. `user_roles.user_id` had
  no foreign key before; a cross-pool grant and a cross-application permission pair were both possible for the
  owner or the platform role.
- **Every policy is one equality now** (`pool_id = current_setting('app.pool_id', true)::uuid`, or `id` on
  `user_pools`): `migrations/rls/enable.sql` has no subquery left. The policy no longer depends on how Postgres
  plans a subquery-per-row, and the child row cannot disagree with its parent because the composite key pins it.
- **The inserts derive the pool from the parent** with a scalar subquery (`(SELECT u.pool_id FROM users u WHERE
  u.id = $user)`, the application for a role or permission, the role for an assignment or a permission pair).
  The auth store keeps no pool plumbing: the row is right by construction, and under the policies a context in
  another pool is refused. `sqlc.yaml`: the `auth` section gains `022` (an application is now read by
  `CreateRole`/`CreatePermission`), `038` and `039`; the `user` section gains `039` (it queries `user_roles`).

## Compatibility

A direct `INSERT` into those ten tables must set `pool_id`, or derive it from the parent as the stores do. Two
writes that used to succeed now fail, and that is the point:

- a role can only be granted to a user of its pool (`user_roles_user_pool_fkey`), and only the application's own
  pool can hold its roles and permissions;
- a role cannot be paired with another application's permission (`role_permissions_permission_pool_fkey`).

The library's own path was already refused by the policies, so no consumer using the stores sees a difference
unless it writes those tables directly; the upgrade guide says so.

## Measured

The plan, not the clock, shows the change: `SELECT id FROM refresh_tokens WHERE user_id = $1` under the policies
went from an index scan with `SubPlan → Index Scan using users_pkey` per row to the same scan with
`Filter: pool_id = current_setting(...)`. On this host the wall-clock difference of the single-row lookups is
inside the noise between runs (the whole run was 15–25 % slower than the one before), so no speed-up is claimed
for them; what is deterministic is that the probe is gone.

## Tests

The whole suite, `task check` and the migration up/down tests. `migrations/rls` seeds the new columns and still
shows that the two pools' visible rows add up to the total and that an insert for another pool is refused.
`TestMeasure` seeds them too and still runs. The auth conformance suite now builds its applications in the
default pool, because a role can no longer be granted across pools, and the seeds that write these tables set
`pool_id`.

## Not done

- `auth`'s **reads** still are not filtered by the pool in Go: its isolation lives in the use case
  (`userInScope`, the pooled sessions and audit) and the policies are the wall. With the column in place, making
  the store filter as the other stores do is mechanical, but it needs the secret lookups to learn their pool
  first ([the design](../designs/2026-10-29-secret-lookups-and-the-pool.md)).
- The in-memory adapters do not model these pools; they mirror the Go rules, and the Go rules do not filter here.
- The measurement still does not cover writes to the RBAC tables or a database larger than memory.
