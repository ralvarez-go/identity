---
title: '**Seeded admin without membership** (identity-service `R134`)'
priority: p2
section: identity
topics:
    - ralvafi
---

`seedAdmin` grants the membership only when it created the account, so an account that existed before the `finance-platform` application (identity-dev, 2026-10-24) got the admin role but no membership and could not sign in (401 `invalid email or password`). Fix is cross-repo: a membership read RPC in `contracts` + identity-service + `identityclient`, then grant only when there is none; or `EnsureAdmin` creating the missing membership server-side. Workaround used: one row in identity-dev's `app_memberships`. Auth behaviour, so ask first.

Moved from ralvafi#dw2jv4.
