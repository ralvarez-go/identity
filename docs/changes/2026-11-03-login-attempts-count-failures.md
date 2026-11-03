---
status: done
project: identity
date: 2026-11-03
related: [backlog/pending/tk0n9c-the-attempt-gate-counts-concurrent-successful-sign-ins-as-fail.md]
---

# Sign-in attempts count failures, and one address signs in one at a time

The attempt gate counted each password attempt **before** the hash was verified (`BeginAttempt`) and
reset the counter only after a success. Record-first is what stops parallel guessing from exceeding
the limit, and it is also why a burst of *correct* sign-ins was refused: 16 concurrent logins with
the right password pushed the count to 16 against a maximum of 5, and the eleven above it got
`ErrLockedOut` (63 of 206 in the sign-in benchmark; none at 4 clients).

## What changed

| Before | After |
|---|---|
| `BeginAttempt` counts the attempt, refuses above the maximum | `Check` refuses only when the recorded **failures** reach it |
| a success `Reset`s, after the fact | a success `Reset`s, and never spends budget |
| parallel attempts race the counter | attempts of one address and client IP take a `keyLock` slot |
| a refused attempt counts too | a refused attempt counts nothing: nothing was verified |

`keyLock` (`auth/keylock.go`) is a keyed permit with a refcount: an entry exists from the first
acquire until the last waiter releases it, so a map of recently seen addresses cannot grow — and a
request cancelled while queued returns its context's error instead of holding the key.

## Why the security property survives

Serializing the attempts of one key is what replaces record-first. With 20 concurrent wrong guesses
against a maximum of 5, exactly 5 reach the hasher and the rest are refused before touching it —
`TestConcurrentWrongGuessesStopAtTheMaximum` and the older
`TestAuthenticate_ParallelWrongPasswordsStopAtTheLimit` pin it. The bound is now "at most the
maximum per process, plus the other replicas' in-flight attempts" instead of exactly the maximum
globally; with the replica count of anything real, that is `max + R − 1` guesses per window.

The other end is the point of the change: `TestConcurrentCorrectSignInsAreNotRefused` runs 16
concurrent sign-ins with the right password against a maximum of 5 and expects none refused and a
budget of zero afterwards.

## What stayed

- `AttemptGate` remains exported and implemented by the three limiters; the service simply does not
  consult it. Removing it would be a breaking change for no benefit.
- The second-factor path keeps record-first (`beginTwoFAAttempt`): its key is one user, its code is
  six digits, and a refused attempt destroys the pre-auth token, so charging the attempt before the
  check is the safer trade there. Worth revisiting on its own.
- `failLoginAttempt` is now a plain `RecordFailure` plus the step-up budget, because there is no
  second path to distinguish.

## Measured after the change

`identity-service/cmd/identity-bench` against identity v3.2.0, dev stack with the service container at
1 CPU, **the default `IDENTITY_LOCKOUT_MAX_FAILURES=5`** (so nothing raised), 10 s per point after the
change and 6–10 s before it, on a host shared with the rest of the dev stack:

| Clients | Before | After |
|---:|---|---|
| 8 | 9 refusals of 236 (6 s window) | **0** of 207, p50 398 ms |
| 16 | 63 of 206 | **0** of 101, p50 1 903 ms |
| 32 | 20 of 203 | **0** of 181, p50 2 098 ms |

Throughput does not change (the CPU bounds it at ~20 sign-ins/s here), and the latency per request is
*higher* at high concurrency, as it should be: the attempts that used to be refused cheaply now do the
full hash and session write. The queue is bounded by the limit itself — after five failures the rest
are refused before the hasher — so the only thing that grows it is a burst of concurrent *successful*
sign-ins, which is the case this fixes.
