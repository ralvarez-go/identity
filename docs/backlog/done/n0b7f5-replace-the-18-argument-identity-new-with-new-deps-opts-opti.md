---
title: 'Replace the 18-argument `identity.New` with `New(deps, opts ...Option)` and `identity.With(...)`'
priority: p1
section: identity
topics:
    - identity
---

keep `NewFromDeps` working; goes before the hooks

plan: [adoption plan, A4](../../plans/2026-10-26-better-auth-adoption.md)
change: [options constructor](../../changes/2026-10-27-options-constructor.md)
