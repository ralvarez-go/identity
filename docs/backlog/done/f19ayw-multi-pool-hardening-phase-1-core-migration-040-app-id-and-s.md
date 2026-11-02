---
title: 'Multi-pool hardening, **phase 1 core (migration 040)**'
priority: p1
section: identity
topics:
    - identity
---

`app_id` and `shared` on the five credential tables with composite foreign keys, the pool settings (`session_scope`, `pat_scope_max`, the platform ceiling `allow_shared`) and `applications.isolated`, ceremonies bound to `(pool, app)`, the backfill and the accepted forced sign-in, `tenancy.UpdatePoolSettings` with the delegated-administration guardrails (the library-owned `pool_setting_approvals`/`pool_setting_approval_votes` tables and `WithRequiredApprovals(n)`, 1 by default, 2 for two-person), revoke on membership or scope change, with ADR 0008 accepted on 2026-10-29

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md)
adr: [ADR 0008](../../adr/0008-bind-credentials-to-the-application.md)
change: [phase 1](../../changes/2026-10-29-multi-pool-phase-1.md), [residuals](../../changes/2026-10-29-multi-pool-phase-1-residuals.md)
