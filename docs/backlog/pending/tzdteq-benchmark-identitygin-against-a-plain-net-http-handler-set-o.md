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

**What remains** is the part that decides whether an `identityhttp` adapter is worth building: (2) end to end with real Postgres,
Valkey and argon2/bcrypt on `POST /login` and token refresh, the Argon2id capacity model (`MaxConcurrent` x `MemoryKiB` per
process) and a p95 target for login and refresh, compared against the handler-level cost above.

review: [the numbers](https://github.com/ralvarezdev/identitygin) (README, Benchmarks)
