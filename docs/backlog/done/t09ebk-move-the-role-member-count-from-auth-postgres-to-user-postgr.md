---
title: 'Move the role-member count from `auth/postgres` to `user/postgres`'
priority: p2
section: identity
topics:
    - identity
---

`user.RoleMemberCounter`, one query owning the RBAC join, read by `rbac.go` from `a.users`; `ProtectLastAdmin` keeps the scan fallback where the store cannot count (in-memory), and the old auth-side query is gone

change: [remove deprecated APIs](../../changes/2026-10-28-remove-deprecated-apis.md)
