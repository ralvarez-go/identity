---
title: 'Finish scoping `sqlc` to the slices: `user` now lists the ten migrations that shape `users` and `user_roles` instead of the whole directory (21 → 10 generated models; the remaining auth tables ride along because `002` creates them with `user_roles`). `CountUsersWithRole` stays in `user`; no snapshot was needed.'
priority: p2
section: identity
---
change: [sqlc user slice](../../changes/2026-10-28-sqlc-user-slice.md)
