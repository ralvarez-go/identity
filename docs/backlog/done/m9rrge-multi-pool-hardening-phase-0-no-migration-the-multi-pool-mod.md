---
title: 'Multi-pool hardening, **phase 0, no migration**'
priority: p1
section: identity
topics:
    - identity
---

the multi-pool mode (strict pool and application, `WithRequiredPool` on `auth`), tokens bound to the application (`client_id`, `RequireApplication`, the pool filter on the active-token check, the older issuer and the remote verifier brought in line), the membership gate at every sign-in point and at refresh, a repoint refused and the code tombstoned, the WebAuthn router per application, the error classification (`Classify`) and the audit of the new refusals, and the `identitytest.NewMultiPool` harness with the attack matrix red first

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md)
adr: [ADR 0007](../../adr/0007-resolve-the-tenant-at-the-edge.md)
change: [phase 0](../../changes/2026-10-29-multi-pool-phase-0.md), [guide](../../guides/multi-pool-operations.md)
