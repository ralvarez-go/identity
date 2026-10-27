---
status: done
project: identity
date: 2026-10-27
related: [plans/2026-10-26-better-auth-adoption.md, backlog/identity.md, reviews/2026-10-27-identitygin-audit.md]
---

# Per-flow request-rate limits (C3)

## Why

The lockout (`auth.AttemptLimiter`) counts failed credential attempts, which is
right for passwords and the second factor. It does nothing for the flows where
every request costs something whether or not it fails: a reset mail, a
verification mail, an email-change mail, an account row. The HTTP layer cannot
say "3 reset mails an hour to this address" because the address is in the body
and the client IP is forgeable (see the audit). The OAuth callback and the magic
link (phase B) are the same kind of flow and must not ship without a limit.

## What changed

- `identity.WithFlowLimit(flow, limiter)` registers a `ratelimit.Limiter` for a
  flow. Flows: `FlowRegister`, `FlowPasswordReset`, `FlowResendVerification`
  (per email address) and `FlowEmailChange` (per user). A flow with no limiter is
  unlimited, as before; a nil limiter is ignored.
- A spent limit returns `*identity.RateLimitedError` (`Flow`, `RetryAfter`),
  matched by `errors.Is(err, identity.ErrRateLimited)`, before the use case does
  any work.
- The key is `flow`, the pool in scope and the address (lower-cased, trimmed) or
  the user id. It is charged before the account is looked up, for known and
  unknown addresses alike, so being limited says nothing about whether an
  account exists. The key holds an address, so it is never logged.
- A limiter failure lets the request through and is logged (the limiters are
  wrapped with `ratelimit.FailOpen`): an outage of the limiter's store must not
  stop people from recovering their accounts.
- The limiters come from `ratelimit/memory` or `ratelimit/valkey`, built with
  `ratelimit.PerWindow`, for example `PerWindow(3, time.Hour)`.
- This needed two additions to `ratelimit` first, `FailOpen` and `PerWindow`; see
  its change record. mcpkit's `httpguard` now uses `FailOpen` too.

## Impact and migration

Additive: nothing changes until a limit is registered. A consumer that registers
one must handle `ErrRateLimited` (429 with `Retry-After`). `identitygin` does not
map it yet, so until it does the error is an unmapped 500; the follow-up is in
the backlog. `identity` now requires the `ratelimit` release that has `FailOpen`
and `PerWindow`.

## Decisions

- The error is explicit, not a silent success. The limit is per address and is
  charged before the lookup, so a 429 is the same for known and unknown
  addresses; a silent drop would only hide from a real user that their request
  did nothing.
- The limit is per address, so someone who knows an address can spend its budget
  and make the owner's request fail for the window. Keep the budget large enough
  for the owner's retries, and keep the IP-keyed limit at the HTTP layer for
  volume.

## Not included

- Login and the second factor: they keep the failed-attempt lockout. Its key is
  the email, which lets anyone lock an owner out; reworking it is a backlog item.
- The OAuth callback and magic-link flows: they take their own `Flow` constants
  when B1 and B3 land.
- Limits keyed on the client IP: the use cases only see `DeviceInfo.IP` on login,
  and it is only as trustworthy as the proxy setup; that stays in `ginkit`.
