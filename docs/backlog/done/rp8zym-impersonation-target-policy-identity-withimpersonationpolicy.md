---
title: 'Impersonation target policy: `identity.WithImpersonationPolicy` runs after the built-in checks and before the'
priority: p3
section: identity
topics:
    - identity
---

hooks with the target account already loaded; a veto wraps `auth.ErrImpersonationDenied`, mints no token and fires no audit event

change: [impersonation policy](../../changes/2026-10-28-impersonation-policy.md)
