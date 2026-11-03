---
title: 'The attempt gate counts concurrent successful sign-ins as failures'
priority: p1
section: identity
topics:
    - identity
---

**Done 2026-11-03**: see [the change note](../../changes/2026-11-03-login-attempts-count-failures.md). The RPC answers
a spent budget as `ResourceExhausted` (429 over Connect), `identityclient` v0.15.0 maps it to `auth.ErrLockedOut`, both apps
answer 429, and identity v3.2.0 counts a sign-in attempt only when the password is wrong, serializing the attempts of one
address and client IP so parallel guessing stays inside the limit. Zero refusals at 8, 16 and 32 concurrent correct sign-ins
with the default lockout. The options below are kept as the record of what was weighed.

Found 2026-11-03 while benchmarking sign-in (`tzdteq` part 2) against identity-service with the default
`IDENTITY_LOCKOUT_MAX_FAILURES=5`: **63 of 206 correct logins were refused with `unauthenticated` at 16 concurrent
clients**, none at 1–4.

Cause: `postgres.Throttle` implements `auth.AttemptGate`, so `Service.beginLoginAttempt` calls `BeginAttempt`, which
counts the attempt **before** the password is verified (`IncrementAttempts`, then `n > max` → `auth.ErrLockedOut`), and the
counter is reset only after a success (`_ = s.limiter.Reset(ctx, key)`). Five correct passwords in flight at once push the
count above the maximum, and the sixth is refused — even though every one of them is about to succeed. Record-first is
deliberate (it stops parallel guessing from exceeding the limit), but it also charges the winners, and a reset cannot undo
a refusal that already happened.

The key is the address **and** the client IP (`loginKey`), so the blast radius is one account behind one address: a retry
storm, an app opening several sessions at once, a load test. It also renders wrong: `ErrLockedOut` maps to
`corekit.KindUnauthenticated` (a credential failure) instead of `KindTooManyRequests`/`429`, so the caller cannot tell to
back off, and an operator sees a spike of "bad password" in the audit trail.

Options, none chosen yet:

0. **DONE 2026-11-03 (the RPC half of option 4).** `identity-service`'s boundary returns `rpc.ErrLockedOut`, and both its gRPC and
   Connect servers map it to `ResourceExhausted` (429 over Connect) with "too many attempts; try again later", so the caller
   can tell a spent budget from a wrong password and the audit trail stops reading a lockout as bad passwords. `identitygin`
   already answered 429. **Consumer leg done 2026-11-03 too:** `identityclient` v0.15.0 maps `CodeResourceExhausted` to
   `auth.ErrLockedOut` (and to `pat.ErrRateLimited` on a token operation), and both apps answer 429 — ralvagym through
   `identitygin`'s table, finance through `respondThrottled`, which runs before its credential branches. Tests pin the chain in
   all three repos. What is left of this item is only the root cause (the options below).

1. **Count only failures, with an in-flight guard.** Keep the atomic increment for the failure path, and cap parallel
   attempts per key separately (a short lease) so a burst cannot exceed the budget without charging the successes.
2. **Decrement on success instead of resetting.** `Reset` is right, but a success that arrives while another attempt was
   refused has to give the budget back; today it cannot know.
3. **Decide the lockout before the attempt and let concurrent attempts through.** `Check` first; on success reset; the
   parallel-guess protection then rests on the step-up challenge (`WithStepUp`), which is the surface designed for it.
4. **At minimum, map `ErrLockedOut` to a distinguishable status** in `identity-service`'s `kindOf` and in `identitygin`, so a
   caller backs off and the audit trail does not read as a credential failure. This one is compatible with any of the above
   and is worth doing first.

Reproduction: seed an account, run `identity-service/cmd/identity-bench` with `-concurrency 8..32` and the default
lockout; raise `IDENTITY_LOCKOUT_MAX_FAILURES` and the failures disappear.
