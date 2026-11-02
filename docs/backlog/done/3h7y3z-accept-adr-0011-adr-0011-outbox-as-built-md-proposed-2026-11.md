---
title: 'Accept [ADR 0011](../../adr/0011-outbox-as-built.md) (accepted 2026-11-02), which accepts ADR 0003 as refined'
priority: p2
section: identity
topics:
    - identity
---

by what the `outbox` module shipped; on acceptance flip the status line of 0003 only

Accepted 2026-11-02: 0011 is `accepted` and 0003 is `accepted` with its body unchanged. The Queue stays unproven by a consumer until the notifier moves onto it, so both modules remain `v0.x`.

adr: [ADR 0011](../../adr/0011-outbox-as-built.md)
