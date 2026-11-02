---
title: 'Benchmark `identitygin` against a plain `net/http` handler set over the same use cases: (1) handler-level with `httptest` and stubbed ports to isolate framework overhead (`b.ReportAllocs`), (2) end to end with real Postgres, Valkey and argon2/bcrypt on `POST /login` and token refresh; write the numbers up as a review, add the Argon2id capacity model (`MaxConcurrent` x `MemoryKiB` per process) and a p95 target for login and refresh, and use them to decide whether an `identityhttp` adapter is worth building'
priority: p3
section: identity
topics:
    - identity
---
