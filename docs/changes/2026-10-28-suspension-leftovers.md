---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-suspension-details.md, backlog/identity.md]
---

# The suspensions with an end get a sweep, a filter and a hook

## Why

[Suspension details](2026-10-27-suspension-details.md) record a reason, an actor and an optional end,
and an elapsed end is honored lazily: the login and refresh lookups reactivate the account when its
owner comes back (`userLookup.settle`). Three gaps were left:

- An account nobody signs into stays `suspended` in the database for ever, with `suspended_until` in
  the past. Every read that does not pass through the login lookup — the admin listing,
  `CountUsers`, a search — keeps seeing a suspension that is over.
- The admin listing cannot show only the suspended accounts, nor the ones whose end has passed, so
  an operator had no way to find the rows the lazy path would have lifted.
- Nothing observes a suspension: an audit trail or a downstream reaction had to be wired by the
  caller around the use case.

## What changed

- `user.SuspensionSweeper`, an optional store capability, and `identity.Service.ReactivateExpired`
  (plus `user.Service.ReactivateExpired`). One `UPDATE` per pool flips the suspended accounts whose
  `suspended_until` is at or before now back to active, clears `suspended_*` and bumps `updated_at`;
  it returns the count and is idempotent. The skill is a single statement, so a concurrent extension
  of a suspension is respected. The library does not schedule it: the consumer runs it (a cron, its
  Taskfile or `tick`).
- `user.ListFilter{Status, ExpiredSuspensions}` and `identity.Service.ListUsersFiltered`, over the
  optional `user.FilteredLister` store capability. The zero filter is every non-deleted account, as
  `ListUsers`; `Status` keeps one lifecycle state; `ExpiredSuspensions` keeps the suspended accounts
  whose end has passed and ignores `Status`. `ListUsers` keeps its signature and behavior.
- `WithAfterSuspend(After[SuspendEvent])`, fired by `SuspendAccount` (no details: `Reason`, `By` and
  `Until` empty) and by `SuspendAccountFor` after the credentials are revoked and the details are
  stored, with `Replaced` true when it replaced an existing suspension's details. The idempotent
  re-suspend of `SuspendAccount` on an already suspended account changes nothing and fires nothing.
- Both shipped stores implement the two capabilities; `user/storetest` gained `ListFiltered` and an
  expired-suspensions sweep case, so the in-memory store cannot drift from the Postgres one. The
  Postgres queries are new (`list_users_filtered.sql`, `reactivate_expired_suspensions.sql`),
  regenerated through sqlc; there is no migration, the columns are the ones 028 added.
- The root returns `auth.ErrUnsupported` when the configured `Accounts` does not offer the
  capability, and `user` gained `ErrUnsupported` for the same case at its level.

## Impact and migration

Additive: no schema change, no signature change, and nothing new runs until a caller invokes it.
To adopt it, schedule `ReactivateExpired` (hourly or daily is enough; the lazy path still handles a
sign-in before the sweep), use `ListUsersFiltered` in the admin screen with
`ExpiredSuspensions: true` to show the backlog the sweep will clear, and register `WithAfterSuspend`
where the audit lives. A custom store keeps compiling; it only loses the two capabilities (the root
answers `auth.ErrUnsupported`), and `storetest` gained two cases a third-party adapter can run.

## Not included

- A `Before` suspend hook: the use case already refuses an invalid target or status, and policy
  can be enforced by the caller; adding a veto later is additive.
- Hooks on the sweep or on `ReactivateAccount`: a sweep of many rows must not run synchronous
  hooks, and its count is the audit record. An `After` hook for an explicit reactivation can be
  added if a consumer needs it.
- Batching the sweep or returning the lifted ids: a single `UPDATE` over one pool's users is cheap;
  add a batch size or `RETURNING` when a consumer measures a need.
- Filtering by anything beyond status and an elapsed suspension (a name search, a date range): add
  to `ListFilter` when a screen asks for it.
