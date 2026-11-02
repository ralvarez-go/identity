---
title: 'Scope the `sqlc` configs to their slice'
priority: p3
section: identity
topics:
    - identity
---

`pat` and `serviceaccount` go from 21 generated models to 1, `tenancy` to 4 and `auth` to 17, each listing only the migrations its queries need (sqlc does not validate FK targets, index-only migrations are skipped); `sqlc:check` is part of `task check`; `user` keeps the full schema until the `user_roles`/`user_status` dependency is decided. A conformance case counts the legacy backup codes in a pool of its own

change: [sqlc scoped to slices](../../changes/2026-10-28-sqlc-scoped-to-slices.md)
