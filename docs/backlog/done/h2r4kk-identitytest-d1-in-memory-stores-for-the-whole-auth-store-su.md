---
title: '`identitytest` (D1): in-memory stores for the whole auth store surface (`auth/memory`), the user store'
priority: p1
section: identity
topics:
    - identity
---

(`user/memory`), PATs (`pat/memory`) and tenancy (`tenancy/memory`), an in-memory `auth.AttemptLimiter`, a conformance suite per slice run by the Postgres adapter too (`user/storetest`, `auth/storetest`, `pat/storetest`, `tenancy/storetest`), and `identitytest` (`NewTestService`, `CreateUser`, `LoginAs`) with an archtest rule against production imports

plan: [adoption plan, D1](../../plans/2026-10-26-better-auth-adoption.md)
