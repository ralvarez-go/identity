---
title: 'Set a p95 target for sign-in, and measure the consumer hop'
priority: p3
section: identity
topics:
    - identity
---

`tzdteq` measured the shape of sign-in and refresh (`docs/backlog/done/tzdteq-...`) but not a target: the box was the shared
dev stack with the service container at **1 CPU and 256 MiB**, so the percentile grew linearly with clients (52 ms at one
client, 1 518 ms at 32) and the throughput stayed near 20 rps. What is missing:

1. **A p95 target on quiet hardware.** The same harness (`identity-service/cmd/identity-bench`), a machine with real cores and
   the container's CPU limit set, and a repeat of the points that matter (1, `MaxConcurrent`, 2 × `MaxConcurrent` clients) for
   bcrypt cost 10 and Argon2id at 19 MiB / t=2 / p=1. The number to write down: the clients at which p95 crosses the target,
   and the memory the hasher needs (`MaxConcurrent × 19 MiB`) against the container limit.
2. **The consumer hop.** Everything so far calls identity-service's gRPC directly. A consumer's `POST /auth/login` adds its own
   middleware and its own gRPC client (ralvagym and finance both do), which the handler-level table in `tzdteq` says is
   negligible — measure it once to confirm, and note the consumer's own login rate limit while doing it (it will answer 429
   long before the hasher is the limit).
3. **Lockout off for the run.** Until `tk0n9c` is fixed, raise `IDENTITY_LOCKOUT_MAX_FAILURES` or more than five concurrent
   sign-ins of one address fail with `Unauthenticated`.
