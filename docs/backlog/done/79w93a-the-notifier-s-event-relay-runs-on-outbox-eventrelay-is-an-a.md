---
title: 'The notifier''s event relay runs on `outbox`'
priority: p2
section: identity
topics:
    - notifier
---

`EventRelay` is an adapter over `outbox.Relay`, the worker uses `Delay`/`Jitter`, `Permanent` is `outbox.Permanent`; no schema change; `notifier-service` `d068628` on `main`, pushed

change: notifier-service `docs/changes/2026-11-01-event-relay-on-outbox.md`
