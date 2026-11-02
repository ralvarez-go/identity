---
title: 'Tenant isolation, first part: user reads and writes by id scoped to the pool (`feat!`), `scope.RequirePool`'
priority: p2
section: identity
---

and `WithRequiredPool()` on the user stores, the login and step-up limiter keys per pool, the audit trail per pool (migration 031) and the append-only audit grant (`migrations/roles`). Design, plan and the open RLS items stay in the backlog.

change: [user store scoped by id](../../changes/2026-10-28-user-store-pool-scoped-by-id.md), [required pool and pooled lockout](../../changes/2026-10-28-require-pool-and-pooled-lockout.md), [audit per pool](../../changes/2026-10-28-audit-events-per-pool.md), [append-only audit roles](../../changes/2026-10-28-audit-append-only-roles.md)
