---
title: 'Closed the `identity ensure-admin` command'
priority: p3
section: identity
topics:
    - identity
---

the CLI cannot build an `identity.Service` without five stubbed ports, so the deployment calls `identity.Service.EnsureRootAdmin` at start-up

adr: [ADR 0010](../../adr/0010-tenant-layer-implementation-decisions.md)
change: [the bootstrap is the deployment's](../../changes/2026-10-30-bootstrap-in-the-consumer.md)
