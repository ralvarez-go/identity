---
status: done
project: identity
date: 2026-10-29
related: [changes/2026-10-28-row-level-security.md, guides/row-level-security.md, designs/2026-10-28-tenant-isolation-threat-model.md, plans/2026-10-28-tenant-isolation-rollout.md]
---

# The platform role is proved and documented; the prefix search and the write path are measured

## Why

[Row-level security](2026-10-28-row-level-security.md) shipped with an untested half. The tests showed what
the application role cannot do; nothing showed that the documented platform role — the connection that
bypasses the policies — can still administer pools and move applications. A deployment would have had to
discover that in production. Two costs were also missing: `SearchByEmail` under the policies and a write.

## What changed

- `testhelper.PlatformPool` (and the shared `enablePolicies` it uses with `RestrictedPool`): a pool whose
  connections switch to a `BYPASSRLS` role, the way an operator's do.
- `TestBypassRoleSeesEveryPool` (`migrations/rls`): with the policies on, the bypass role sees every row of
  all 18 tables with the parameter unset, and a plain role sees none.
- `TestRowLevelSecurity_PlatformRoleAdministersPools` (`tenancy/postgres`): the platform store, built with no
  row-level-security option and no pool on the context, lists every pool, creates one, reads another tenant's
  application, moves it onto the new pool, and deletes both. The test above it keeps the counterpart: the
  application role can do none of that.
- [The operating guide](../guides/row-level-security.md): the two roles, what needs the platform role, how to
  turn the policies on, the cost table and what is not covered. Two quiet failures are stated there: a
  retention job under the application role deletes nothing and returns 0, and pool administration answers
  "not found" rather than "forbidden" to a tenant connection.
- `TestMeasure` gained two statements: the `ILIKE` prefix search (`SearchByEmail`) and a single-row `UPDATE`.

## Measured (2026-10-29, p50)

| Statement | No policies | Policies on |
|---|---|---|
| users by email + pool | 62 µs | 46 µs |
| users by id + pool | 61 µs | 46 µs |
| refresh token by hash | 74 µs | 77 µs |
| access token is active | 66 µs | 56 µs |
| sessions of a user | 63 µs | 75 µs |
| update user name by id + pool | 41 µs | 88 µs |
| users search by prefix (`ILIKE`) | 5,899 µs | 6,000 µs |

The prefix search was never an RLS problem. The plan is an index scan on `users_pool_email_active_key` with
`email ILIKE 'u1%'` as a filter, so it walks the pool's index entries until the limit is filled: ~6 ms for
20,000 users per pool, policies or not. The exact lookup on the same table is 46 µs. The write roughly
doubles (41 → 88 µs) because the policy is applied to the old row and checked on the new one.

## Concurrency (same run)

16 workers × 250 calls each on a pool of 16 connections (p50 over all 4,000 calls):

| Statement | No policies | Policies on |
|---|---|---|
| users by email + pool | 157 µs, 59.0k calls/s | 165 µs, 82.4k calls/s |
| users by id + pool | 159 µs, 80.4k calls/s | 171 µs, 77.7k calls/s |
| refresh token by hash | 233 µs, 50.6k calls/s | 251 µs, 52.0k calls/s |
| access token is active | 226 µs, 56.2k calls/s | 240 µs, 58.0k calls/s |
| sessions of a user | 226 µs, 56.4k calls/s | 263 µs, 49.0k calls/s |
| users search by prefix (`ILIKE`) | 13.4 ms, 1,208 calls/s | 13.7 ms, 1,178 calls/s |
| update user name by id + pool | 137 µs, 91.8k calls/s | 286 µs, 46.7k calls/s |

The policies add no lock, so throughput holds within the noise of one run, except on the write, which halves
as it does one call at a time, and on the prefix search, which was already CPU-bound: 4,000 calls of a scan
divide the same throughput. The p50 at 16 clients is two to four times the sequential one everywhere — the
pool and the container's CPU are shared, not the policy.

## Not done

- A database larger than memory is still unmeasured.
- `PruneTokens` and `PruneAudit` were not exercised under each role; the audit half is covered by
  `TestAudit_AppendOnlyRoleCannotRewriteHistory` and the token half follows from the policies, not from a test.
- The gaps the [guide](../guides/row-level-security.md) lists remain open: the lookups by secret before the
  pool is known, and the missing code-level filters in `auth`, `pat`, `tenancy` and `serviceaccount`.
