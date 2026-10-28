---
status: done
project: identity
date: 2026-10-28
related: [reviews/2026-10-27-identitygin-audit.md, changes/2026-10-27-vuln-and-leak-gate.md, backlog/identity.md]
---

# The login lockout key includes the client IP

## Why

`Authenticate` counted failed passwords under `login:<email>`. The counter protected an account
from guessing, but it also meant that anyone who knew an address could spend the whole budget from
anywhere and lock the owner out until the window expired — a denial of service on any address a
third party can name. The [identitygin audit](../reviews/2026-10-27-identitygin-audit.md) recorded
it as a medium finding and tied the fix to trusting the client IP; `TrustProxies` and
`CheckTrustedProxies` have since landed, so the IP the adapter hands to `DeviceInfo` can be made
dependable.

## What changed

- `loginKey(email, ip)` builds `login:<email>|<ip>`: the address, trimmed and lower-cased as before,
  plus the client address the attempt came from (`auth.DeviceInfo.IP`). A client IP never contains
  the separator, so a pair cannot collide with another.
- `Authenticate` uses that key for both the check and the failure it records; a successful sign-in
  resets only that client's counter. The second-factor counter (`2fa:<userID>`) is untouched.
- `Service.CheckAttempts`, `RecordFailure` and `ResetAttempts` (the `LoginThrottle` interface) take
  the client IP as a second argument, so a consumer running its own login form charges the same
  counter. **Breaking:** they had one argument. No consumer in the workspace called them.
- An empty `DeviceInfo.IP` keeps `login:<email>`, the account-wide key of earlier versions: a
  non-HTTP caller, or a test, does not silently lose the lockout. Its DoS characteristic remains,
  and the docs say so.

## Impact and migration

The behaviour change is the point: failures from one address no longer lock the account out for
another. In exchange, the account is no longer capped across addresses — a distributed attacker, or
one holding a large IPv6 prefix, gets one budget per address. That case now rests on 2FA, the
password policy and the application's edge limits; a step-up (CAPTCHA) before the lockout is the
remaining half of the original backlog item, recorded as a follow-up.

The fix is only as good as the IP: gin's default trusts every `X-Forwarded-For`, so a deployment
that has not configured trusted proxies hands identity an address the client chooses, and with it a
fresh counter. Mount `identitygin.TrustProxies` and `CheckTrustedProxies` at startup (the adapter's
README says why), or set `DeviceInfo.IP` from the edge. The Postgres throttle stores a hash of the
key, so migration 019 needs no change; rows written with the old key expire with their window.

## Not included

- A step-up challenge (CAPTCHA) that would let the account keep an address-wide cap without the
  DoS; it needs a new port, a new error for the caller and an implementation, and no consumer has
  asked for one.
- Normalizing IPv6 prefixes (`/64`) before keying: it would tighten the distributed case and
  loosen shared networks, and the trade-off needs a decision of its own.
