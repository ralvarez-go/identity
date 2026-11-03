---
title: 'Benchmark `identitygin` against a plain `net/http` handler set over the same use cases'
priority: p3
section: identity
topics:
    - identity
---

**(1) handler level, done 2026-11-03.** `identitygin/bench_test.go` runs the same two use cases (`ValidateAccessToken`, then
`GetUserPermissions` in the permission variant) behind `net/http` and behind gin with the adapter, over a stub service, so the
difference is the adapter. On a 13th Gen Intel i7-13620H (`-count=3`, `-benchmem`):

| Path | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `RequireAuth` over gin | ~2 200 | 6 195 | 19 |
| the same over `net/http` | ~1 870 | 5 677 | 15 |
| `RequireAuth` + `RequirePermission` over gin | ~2 470 | 6 211 | 20 |
| the same over `net/http` | ~2 100 | 5 677 | 15 |

The adapter costs about 300–400 ns and 4–5 allocations per request at this level, which is small next to a database or a hash.

**(2) end to end, done 2026-11-03** with `identity-service/cmd/identity-bench`: the user-facing gRPC API (which is what a
consumer calls), real Postgres, real Valkey, real hasher, N concurrent clients minting their service token with
`client_credentials`, 10 s per point after a 3 s warmup. Dev stack with the service container at **1 CPU and 256 MiB**:

| Hasher | Conc. | login p50 | login p95 | login rps | refresh p50 | refresh p95 | refresh rps |
|---|---:|---:|---:|---:|---:|---:|---:|
| bcrypt cost 10 | 1 | 52 ms | 54 ms | 19 | 3.7 ms | 4.4 ms | 267 |
| bcrypt cost 10 | 8 | 509 ms | 754 ms | 15 | 8.5 ms | 23 ms | 677 |
| bcrypt cost 10 | 32 | 1 518 ms | 2 162 ms | 22 | 13 ms | 23 ms | 1 865 |
| bcrypt cost 12 | 1 | 198 ms | 217 ms | 5 | 4.2 ms | 5.1 ms | 182 |
| bcrypt cost 12 | 32 | 5 666 ms | 6 583 ms | 7 | 14 ms | 26 ms | 712 |
| Argon2id 19 MiB, t=2, p=1 | 1 | 23–24 ms | 26–27 ms | 43 | 3.7 ms | 4.5 ms | 268 |
| Argon2id 19 MiB, t=2, p=1 | 4 | 79–81 ms | 100–104 ms | 55 | 5–6 ms | 7–67 ms | 105–627 |

What it decides:

- **The adapter is irrelevant to sign-in latency.** 300–400 ns against 23–52 ms of hashing is 0.001%: an `identityhttp`
  adapter would not move any of these numbers, and the handler-level table above already answers the question. Do not build it.
- **Refresh is cheap and scales.** p95 stays at ~22 ms while throughput reaches 1 800 rps with 32 clients, so the session
  path (Postgres + tokens) is not the constraint. Sign-in is.
- **bcrypt scales exactly with cost**: cost 12 takes four times cost 10 (198 ms against 52 ms), which validates the harness.
- **Argon2id at the OWASP parameters is cheaper than bcrypt cost 10 on this CPU** (23 ms against 52 ms) and its cost is
  memory: 19 MiB per hash, so `MaxConcurrent × 19 MiB` has to fit the container (4 slots would need 76 MiB of the 256 MiB).
- **Capacity, honestly:** with 1 CPU there is no p95 target to promise — the percentile grows linearly with clients
  (52 → 1 518 ms at 32) and the throughput stays at ~20 rps, because the hashes queue for one core. A target needs a quiet
  machine with real cores: this box was shared with the rest of the dev stack and with image builds, and one 16-client
  Argon2id run varied between 34 and 55 rps.

Two bugs came out of the run, both recorded in `identity-service/docs/changes/2026-11-03-sign-in-benchmark.md`: the console
build wrote to a path that no longer existed (the image could not be built, and the dev stack served an older one), and
concurrent *correct* sign-ins trip the attempt throttle (`tk0n9c`).

**Follow-ups** (both parts are done, so the item closes): a p95 target on quiet hardware and the same measurement through a
consumer's REST login are `p95tgt`; the attempt gate that refuses concurrent correct sign-ins is `tk0n9c`.
