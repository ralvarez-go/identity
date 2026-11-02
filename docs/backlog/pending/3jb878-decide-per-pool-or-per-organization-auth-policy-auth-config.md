---
title: 'Decide per-pool or per-organization auth policy'
priority: p3
section: identity
topics:
    - identity
---

`auth.Config` (password policy, MFA, SSO, WebAuthn RP) is per instance, and `user_pools` only holds `session_scope`, `pat_scope_max` and `allow_shared`. If business tenants need different policies inside one instance, add a per-pool/organization policy or require separate instances. Document the chosen model.
