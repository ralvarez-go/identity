---
title: 'Durable mail for identity through `outbox.Queue`, only if a deployment embeds identity without the notifier'
priority: p3
section: identity
topics:
    - identity
---

and cannot lose mail on a crash (identity-service already gets it from `notifierclient`). Designed 2026-11-01: a job holds the flow, the address and the scope, never a token; the deployment runs the worker. Gated on that question and on a failed-job view in the kit

design: [identity durable mail through outbox](../../designs/2026-11-01-identity-durable-mail-through-outbox.md)
