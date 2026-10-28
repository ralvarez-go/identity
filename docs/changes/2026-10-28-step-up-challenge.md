---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-28-login-lockout-key.md, reviews/2026-10-27-identitygin-audit.md, backlog/identity.md]
---

# A step-up challenge caps login guessing per address

## Why

The [login lockout key change](2026-10-28-login-lockout-key.md) moved the failed-password counter to
`login:<email>|<ip>`, which removed the denial of service but left the account uncapped across
client addresses: a distributed attacker, or one holding a large IPv6 prefix, gets a fresh failure
budget per address. The change record named a CAPTCHA-style step-up as the missing half, and the
backlog carried it as the remaining follow-up of the identitygin audit.

## What changed

- `auth.ChallengeVerifier`, a one-method port (`Verify(ctx, ChallengeProof)`), with
  `ChallengeProof{Token, Email, IP}`. It checks the proof the front end obtained — a CAPTCHA
  response token, say. `auth.Extensions.Challenge` wires it.
- `auth.Config.StepUpAfter` (zero disables, the default) is the number of wrong passwords an address
  may spend **across every client IP** before a proof is demanded. The counter is
  `stepup:<email>`, folded like the login key and kept in the same `AttemptLimiter`, so it shares
  its window. With an `AttemptCounter` the budget is independent of the limiter's own threshold;
  without one, the limiter's lockout of that key is the trigger, as with `MaxTwoFAAttempts`.
- `AuthenticateWithChallenge(ctx, email, password, challenge, device)` is `Authenticate` carrying
  the proof. It is deliberately **not** part of `Authenticator` (`ChallengeAuthenticator` is the
  optional interface callers type-assert), so no outside implementation breaks.
- The check runs **before** the per-IP attempt gate. Over the budget, a missing proof returns
  `auth.ErrChallengeRequired` and a rejected one wraps it; neither is verified as a password nor
  counted, and neither grows the budget. A correct password resets both counters.
- `identity.WithStepUp(StepUpConfig{Verifier, After})` wires the port and the budget (5 when
  `After` is zero), `identity.Service.LoginWithChallenge` passes the proof, and `Login` keeps its
  signature and behaves as the same call without one. A deployment that does not call
  `WithStepUp` is unchanged.
- `auth.Service.Validate` (run by `identity.New`) fails with `auth.ErrChallengeConfig` for a
  negative budget or a positive one with no verifier: a misconfiguration stops the process instead
  of silently disabling the control.
- `identitygin.ErrorProblem` maps `ErrChallengeRequired` to 428 Precondition Required. The password
  login route belongs to the application, so it reads the proof and calls `LoginWithChallenge`.
- Tests: the address budget shared across IPs and case variants, the rejected proof keeping its
  cause, the reset on success, the no-`AttemptCounter` fallback, the startup validation, and an
  end-to-end login over `identitytest`.

## Impact and migration

Additive and off by default: nothing changes until `WithStepUp` is passed. To adopt it, implement
`auth.ChallengeVerifier` for the provider the front end uses, pass `WithStepUp`, add the proof field
to the login body and call `LoginWithChallenge`; map 428 to "show a new challenge and retry". Size
`After` against the limiter's window: a legitimate user who fails that many times (a password
manager behind a proxy, a typo run) is asked to solve a challenge until the window ends or they sign
in.

The verifier fails closed: an invalid proof and a provider outage both return
`ErrChallengeRequired`, so a CAPTCHA outage blocks challenged logins until it recovers. That is
deliberate — failing open would hand the attacker the unlimited budget the control exists to remove
— and the `stepup:` counter expires with its window either way.

## Not included

- A provider adapter (`auth/turnstile`, `auth/hcaptcha`, ...): the backlog rule is to extend a kit
  when a second consumer imports it, and the owner picks the provider.
- A challenge on the magic-link, OAuth or passkey paths: they do not spend a password budget, and
  the second factor already has its own counter.
- Raising `After` per account tier, or choosing the challenge from the server: the verifier owns
  that policy.
- Normalizing IPv6 prefixes before keying (`/64`): the per-IP trade-off still needs its own
  decision, as the lockout change recorded.
