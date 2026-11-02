---
title: 'Metrics and tracing baseline for the notifier'
priority: p3
section: identity
topics:
    - notifier
---

OpenTelemetry API in the library code, `otelpgx` for pgx, `valkeyotel` for Valkey; queue depth, delivery latency, send failures by provider, retries and DLQ size; revisit if the queue moves to River (it ships OpenTelemetry middleware)
