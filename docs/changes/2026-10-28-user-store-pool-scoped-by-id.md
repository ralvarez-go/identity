---
status: done
project: identity
date: 2026-10-28
related: [designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md]
---

# User reads and writes by id are scoped to the pool

## Why

The [threat model](../designs/2026-10-28-tenant-isolation-threat-model.md) (F2) found that `FindUserByID`,
`FindUsersByIDs` and thirteen `UPDATE users … WHERE id = $1` statements ignored the pool, so every `user.Service`
method, which starts with `FindByID`, could act on a user of another pool given its id.

## What changed

- Fifteen queries in `user/postgres/queries/` add `AND pool_id = …`; `CountUsersWithRole` also counts only the pool's users.
- The Postgres store passes `scope.Pool(ctx)` to each; the in-memory store checks the same pool in `FindByID`,
  `FindByIDs`, `Update`, `ConfirmPendingEmail` and `mutate`.
- `user/storetest` gains `OtherPoolIsolation` (reads, lists, counts and thirteen writes from a second pool), and the
  expired-suspension case now acts on its other-pool user from that pool's context.

## Compatibility

`feat!`. `user.RecordReader.FindByID` was documented as "by primary key"; it is now "by primary key within the pool".
A consumer that acts on a user across pools must call `scope.WithPool` with the user's pool. Consumers have not yet
been audited for that pattern (listed in the upgrade guide).

## Tests

`go test ./...` passes, Postgres suites included (not with `-race`).
