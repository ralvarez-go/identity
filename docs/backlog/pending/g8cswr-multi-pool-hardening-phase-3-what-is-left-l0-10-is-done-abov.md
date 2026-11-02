---
title: 'Multi-pool hardening, **phase 3, what is left** (L0-10 is done above)'
priority: p1
section: identity
topics:
    - identity
---

the caller side and the token endpoint of `identitygin` (`RequireCaller`, the reference layout under level 0, over `ServiceTokens`), the new modules `identityconnect` and `identitygrpc` (interceptors, error mapper, metadata helpers, no message types), `identityclient` checking `client_id`, the conformance suite through a `Driver` (L0-19), and the strict mode as the v3 default. All of it is in other modules except the `Driver` suite and the default

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md), [deployment and consumption models](../../designs/2026-10-29-deployment-and-consumption-models.md)
