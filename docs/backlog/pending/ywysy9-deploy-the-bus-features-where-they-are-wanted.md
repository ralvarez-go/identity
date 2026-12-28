---
title: 'Deploy the bus features where they are wanted'
priority: p2
section: identity
topics:
    - identity
---

the app migration `040` (`audit_outbox`), the `NATS_*`, `AUDIT_SINK`, `EVENTS` and `METRICS_ADDR` settings; the other consumer's `NATS_*`, `AUDIT_SINK` and `METRICS_*` settings. Both need a NATS user per app. Owner's call per environment
