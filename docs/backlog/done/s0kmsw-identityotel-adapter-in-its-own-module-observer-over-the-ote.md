---
title: '`identityotel` adapter in its own module'
priority: p3
section: identity
topics:
    - identity
---

`Observer` over the OTel API (login counter and duration histogram, refresh and impersonation counters, login/refresh spans), no PII labels, no exporter, tested with the SDK manual reader and span recorder; needs identity's `Observer` release

plan: [adoption plan, C9](../../plans/2026-10-26-better-auth-adoption.md)
change: [observer port](../../changes/2026-10-28-observer.md)
