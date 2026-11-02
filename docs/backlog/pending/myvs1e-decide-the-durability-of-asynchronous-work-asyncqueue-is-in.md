---
title: 'Decide the durability of asynchronous work: `asyncQueue` is in memory, so a crash loses queued mail and password re-checks (a token can be requested again; a re-check retries on the next login). When a consumer needs retries, move the jobs to `outbox` (the Queue and the Relay exist since 2026-11-01; mail can go to the notifier library) and consider splitting the worker into its own process; the API keeps the fast path'
priority: p3
section: identity
topics:
    - identity
---
