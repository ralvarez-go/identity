---
status: done
project: identity
date: 2026-10-18
related: []
---

# Token purge review (R86)

Only `audit_events` and `auth_attempts` were pruned; `access_tokens`, `refresh_tokens` and
`one_time_tokens` grew forever. `postgres.Store.PruneTokens` (2.12.0, `auth.TokenPruner`) deletes
the expired ones in batches. This note records the review of that query and the index it needs.

## Reuse detection

`Refresh` treats a presented token that is revoked and has a successor (`rotated`, derived from a
child row pointing at it) as theft and revokes the user's sessions.

- `PruneTokens` deletes only on `expires_at`, so a revoked or used token that has not expired is
  never touched.
- A parent can be deleted while its successor is still retained. The statement detaches the
  successor (`rotated_from_id = NULL`) first; nothing reads a token's own `rotated_from_id`, only
  the children of the presented token, so detection for every retained token is unchanged.
- What is lost: the theft signal for a token that expired more than the cutoff ago. It answers
  `ErrTokenInvalid` instead of `ErrTokenReuse` and could mint nothing either way. Pick a cutoff
  (30 days is the intended default for a job) that covers how long that signal matters.
- Known edge, not handled: a child whose own `expires_at` is earlier than its parent's (only
  after the session TTL was lowered) can be pruned while the parent is still retained; replaying
  that revoked parent would then read as an explicit logout instead of theft. Guarding it needs a
  `NOT EXISTS` on the parent in the batch select; measured at about 200 ms per 5000-row batch.

## Index: `expires_at` is needed (migration 026)

Postgres 18.6, rows inserted chronologically, 1000-row batch, a day's worth (~2%) of rows past the
cutoff and scattered. Each run of `PruneTokens` ends with a probe that deletes nothing.

| Table, rows | Case | No index | `expires_at` index |
| --- | --- | --- | --- |
| `access_tokens`, 400k (58 MB) | batch of 1000 | 64 ms, seq scan | 4.4 ms, bitmap index scan |
| `access_tokens`, 400k | closing probe | 102 ms, seq scan | 0.7 ms, index scan |
| `refresh_tokens`, 480k | closing probe | 222 ms, seq scan | 14 ms |
| `refresh_tokens`, 480k | batch of 1000 with the detach step | 97 ms | 172 ms (noisy, the box ran at load 88) |

The index is 8.8 MB at 400k rows. The probe and every batch whose rows are few and scattered read
the whole table without it, a cost that grows with the table; with a large backlog (most rows
expired) the planner still seq-scans and stops at the first 1000, so the index does not slow the
first catch-up. Migration 026 adds the three indexes; `CREATE INDEX IF NOT EXISTS`, so a very
large deployment can build them `CONCURRENTLY` under the same names before upgrading.

Row counts stay flat by construction once a job runs: the tables hold the live rows plus those
that expired less than the cutoff ago. No login soak was run.

## Enabling it in a service

Build the store once (`postgres.NewStore(pool)`) and call
`store.PruneTokens(ctx, time.Now().Add(-30*24*time.Hour), 0)` from the ticker that calls
`PruneAudit`; daily is plenty. A zero batch takes `DefaultPruneBatch` (1000).
