---
title: 'Multi-pool hardening, phase 1 core (migration 040)'
priority: p1
section: identity
topics:
    - identity
---

`app_id`/`shared` on the five credential tables with composite foreign keys, `session_scope`/`pat_scope_max`/`allow_shared` and `applications.isolated`, the `pool_setting_approvals`/`pool_setting_approval_votes` tables with `WithRequiredApprovals(n)` and the approval flow, the PAT scope, the scoped OAuth/WebAuthn/pre-auth ceremonies, the acceptance rule in memory and Postgres, and the `CredentialRevoker` port

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md)
adr: [ADR 0008](../../adr/0008-bind-credentials-to-the-application.md)
change: [phase 1](../../changes/2026-10-29-multi-pool-phase-1.md)
