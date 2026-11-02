---
title: 'Multi-pool hardening, phase 2, L0-9'
priority: p1
section: identity
topics:
    - identity
---

every pool-scoped `auth` query and memory operation filters by `pool_id` (roles, permissions, user_roles, role_permissions, credentials, backup codes, accounts, tokens, one-time tokens and trusted devices); `auth/storetest` gained the `OtherPoolIsolation` and trusted-device pool cases; the matrix row “auth store method called under pool B with a pool A id, with RLS off” runs in `RunAttackMatrix` over the existing `auth.RoleStore`, `auth.PermissionStore` and `auth.CredentialStore` ports

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md)
change: [L0-9 auth filters](../../changes/2026-10-29-auth-store-pool-filters.md)
