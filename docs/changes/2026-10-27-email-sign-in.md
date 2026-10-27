---
status: done
project: identity
date: 2026-10-27
related: [designs/2026-10-27-email-sign-in.md, adr/0004-oauth-sign-in-trust-model.md, changes/2026-10-27-flow-limits.md, changes/2026-10-27-oauth-sign-in.md, backlog/identity.md]
---

# Magic link and email code sign-in (B3)

## Why

Every way in still started with a password, a passkey or a provider. A user who forgot
their password could recover it, but not simply sign in by proving they control the
address, which is what a mailed link or a short code does. Both reuse the one-time-token
store registration and reset already use.

## What changed

- `identity.WithEmailSignIn(EmailSignInConfig)` enables two independent flows. Off by
  default; `New` fails with `ErrEmailSignInConfig` for no flow enabled, a negative or
  out-of-range interval or count, a composer that cannot build the messages, or an
  authenticator without the capabilities.
- **Every interval and count is configuration**, defaulted when zero:
  `MagicLinkTTL` (`DefaultMagicLinkTTL`, 15 minutes), `EmailCodeTTL`
  (`DefaultEmailCodeTTL`, 10 minutes), `EmailCodeLength` (`DefaultEmailCodeLength`, 6, between
  `auth.MinEmailCodeLength` 4 and `auth.MaxEmailCodeLength` 10) and `EmailCodeMaxAttempts`
  (`DefaultEmailCodeMaxAttempts`, 5). The lockout window of the code flow is the window of the
  `AttemptLimiter` the service is wired with, so it is set where that limiter is built; the
  per-address request limits are `WithFlowLimit` with the new `FlowMagicLink` and
  `FlowEmailCode`.
- `RequestMagicLink` / `FinishMagicLink`: a long random token of the new kind
  `auth.OTTMagicLink`, consumed with the existing `ConsumeOTT` (single use, expiry, pool
  scope).
- `RequestEmailCode` / `FinishEmailCode(email, code)`: a numeric code of the new kind
  `auth.OTTEmailCode`. A code is too small to look up by its hash alone and the stored hash
  is unique, so the hash is salted with the user id, the finish step takes the address and
  the code is checked for the user found by it (`auth.EmailCodeAuthenticator`,
  `Service.IssueEmailCode` / `VerifyEmailCode`). Every attempt is counted against the
  address, known or not, before the check; more than `EmailCodeMaxAttempts` wrong tries is
  `auth.ErrLockedOut` and revokes the outstanding code, and an unknown address fails the same
  way and the same number of times.
- A request answers the same success for every address (unknown, suspended or deleted gets no
  mail and no error), the per-flow limit is charged before the lookup, and `Config.AsyncMail`
  removes the latency difference. A new request revokes the user's earlier unused token or
  code of that kind; a successful finish revokes the rest.
- A finish signs in through `AuthenticateExternal`: a user with TOTP gets `NeedsTwoFA` and a
  pre-auth token, so an email proof is a first factor and never skips 2FA (ADR 0004);
  `AfterLogin` fires for a completed sign-in, including after `CompleteTwoFA`. A pending user
  is claimed (password and sessions cleared, then verified) with the same
  `claimPendingUser` OAuth uses.
- Neither flow creates accounts.
- The two messages are an optional composer capability, `SignInEmailComposer`, with a
  context-aware variant. `DefaultEmailComposer` and `LinkEmailComposer` implement it;
  `LinkEmailComposer` gains `MagicLinkPath` (default `/magic-link`) and sends a code as
  text, not as a link.
- No schema change: the one-time-token `kind` column is free text.
- `identitytest.Mailer.LastToken` reads the token or code out of the last recorded message.

## Impact and migration

Additive and off by default. A consumer that enables a flow needs a composer with the sign-in
messages (the default and link composers have them; a custom one must add `MagicLink` and
`EmailCode`, or their `...For` variants), and an HTTP layer with four routes
(`identitygin`, in the backlog). `FinishEmailCode` answers `auth.ErrLockedOut` and the
`FinishMagicLink` / `FinishEmailCode` pair `auth.ErrTokenInvalid`, `ErrTokenUsed` and
`ErrTokenExpired`, which consumers should map.

## Not included

- Creating accounts from a sign-in request (`AllowSignUp`).
- A same-browser binding for the magic link: a link can be opened on another device, which is
  the point of the flow, at the cost of the usual login-CSRF exposure.
- The routes and the response mappings: `identitygin`.
- Hooks beyond `AfterLogin`.
- Email addresses are matched as stored, as everywhere in the module (no case folding); only
  the rate-limit and attempt counters fold case, so differently-cased spellings of one
  address share a budget.
