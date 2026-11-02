---
title: 'Extract the shared outbox kit, Relay first'
priority: p2
section: identity
topics:
    - identity
---

module `go.ralvarez.dev/outbox` v0.1.0 (2026-11-01): `Event`/`NewEvent`, `Store`/`Writer`/`Sink`/`Transactor`, `Relay` (`Pass`, `Run` over `tick`), `Backoff`, `Permanent`, the `memory` adapter (transactional) and the `postgres` adapter (`outbox_events`, `FOR UPDATE SKIP LOCKED`, concurrent-claim test), and the `storetest` conformance suite

adr: [ADR 0003](../../adr/0003-shared-outbox-kit.md)
design: [outbox and notifier as libraries](../../designs/2026-10-31-outbox-and-notifier-libraries.md)
