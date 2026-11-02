---
title: 'Move the notifier''s `Worker` and dispatchers onto the kit''s `Queue`, `Worker` and `PollDispatcher`.'
priority: p3
section: identity
topics:
    - notifier
---

The contract is proven (2026-11-01): the notifier's own tables pass `storetest.RunQueue` through a test adapter, 20 cases over memory and Postgres, after the suite learned to describe consumer-owned tables (`outbox` commit `8ba8b1f`, unreleased). What is left is the rewrite itself: the rate-limit reservation that is held until the outcome is recorded, `natsjs`'s lease-token dispatcher and about 400 lines of tests change, for no behaviour gain. Do it only if a second consumer of the Queue appears

design: [River or our own Queue](../../designs/2026-11-01-river-vs-own-queue.md)
