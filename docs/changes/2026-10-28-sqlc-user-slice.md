---
status: done
project: identity
date: 2026-10-28
related: [backlog/identity.md, changes/2026-10-28-sqlc-scoped-to-slices.md]
---

# sqlc: the user slice lists its own migrations

## Why

[sqlc scoped to slices](2026-10-28-sqlc-scoped-to-slices.md) left `user` on the whole `migrations/` directory.
Every other slice already listed only what it queries.

## What changed

The `user` section of `sqlc.yaml` lists `001`, `002`, `003`, `006`, `007`, `012`, `021`, `023`, `028` and `030`,
the migrations that create or change `users`, `user_roles` and the `user_status` enum. Generated models in
`user/postgres/db` go from 21 to 10 tables; `User` keeps every column. No query moved, no migration file moved.

## Why not a snapshot

`CountUsersWithRole` joins `user_roles` and `users`, both reachable through the migration list, so a
`schema/user.sql` snapshot and its drift test would have added a second source of truth for no gain.
`002` still creates the auth tables next to `user_roles`, so those models remain in the user package.

## Tests

`task sqlc:check`, `go build ./...` and `go test ./user/...` (Postgres conformance suite) pass.
