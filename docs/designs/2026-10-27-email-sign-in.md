---
status: active
project: identity
date: 2026-10-27
related: [adr/0004-oauth-sign-in-trust-model.md, designs/2026-10-27-oauth-relying-party.md, changes/2026-10-27-flow-limits.md, plans/2026-10-26-better-auth-adoption.md]
---

# Magic link and email code sign-in (B3)

Sign in by proving control of an email address: follow a link, or type a short code, sent to it.
Two independent flows over the one-time-token store that registration and password reset already
use. Off by default: nothing sends sign-in mail until `identity.WithEmailSignIn` enables a flow.

## Approach

Both flows are a request that mails something and a finish that signs the user in. The request
answers the same way for every address, as `Register` and `RequestPasswordReset` do: a success that
says nothing about whether an account exists, and `ErrRateLimited` from the per-flow limit, which is
charged before the lookup so it says nothing either.

**Magic link.**
- `RequestMagicLink(ctx, email)` finds the active (or pending, below) user, revokes the user's
  earlier magic-link tokens, issues a long random token of the new kind `auth.OTTMagicLink` (TTL
  `EmailSignInConfig.MagicLinkTTL`, default 15 minutes) and mails the link. An unknown, suspended or deleted
  address gets the same success and no mail.
- `FinishMagicLink(ctx, token, device)` consumes the token with the existing `ConsumeOTT`
  (single use, expiry, pool scope) and signs the user in.

**Email code.**
- `RequestEmailCode(ctx, email)` does the same with a six-digit code of the kind
  `auth.OTTEmailCode` (TTL `EmailSignInConfig.EmailCodeTTL`, default 10 minutes).
- `FinishEmailCode(ctx, email, code, device)` takes the address as well as the code. A code is
  small, so the store cannot look it up by hash alone as it does a link token: two users could hold
  the same code, and the `one_time_tokens.hash` column is unique. The stored hash is therefore
  salted with the user id (`tokenhash.Sum` of the kind, the user id and the code), the finish step
  finds the user by address first, and the code is checked against that user's own hash.
- Guessing is bounded per address: each attempt is counted before it is checked (the
  `AttemptLimiter` already used for the second factor), `EmailSignInConfig.EmailCodeMaxAttempts` wrong tries
  (default 5) lock the address for the limiter's window and revoke the outstanding code. The key
  is the pool and the normalized address, charged for known and unknown addresses alike, so an
  unknown address fails the same way and the same number of times as a known one.

Rules both flows share:
- Signing in goes through `AuthenticateExternal`, so a disabled or unverified account is refused
  and a user with TOTP gets `NeedsTwoFA`: an email proof is a first factor and never skips 2FA
  (ADR 0004). `AfterLogin` fires for a completed sign-in.
- A pending user (registered, never verified) who proves control of the address is claimed as in
  OAuth: the password and sessions are cleared first, so whoever pre-registered the address with a
  known password cannot inherit the login, then the account is verified.
- A successful finish revokes the user's other unused tokens of that kind.
- Neither flow creates an account. An unknown address gets the neutral answer and nothing else;
  creating accounts from a sign-in request would be registration by another door (it would need the
  `BeforeRegister` hooks, a pending account at request time and an abuse limit of its own) and is
  left for when a consumer asks.
- The mail is built by the configured `EmailComposer`. The two new messages are an optional
  capability of the composer (`SignInEmailComposer`, with a context-aware variant like the existing
  ones); `DefaultEmailComposer` and `LinkEmailComposer` implement it (`LinkEmailComposer` gets a
  `MagicLinkPath`). Enabling a flow with a composer that lacks it fails at `New`
  (`ErrEmailSignInConfig`).
- With `Config.AsyncMail` the work runs in the background as for reset, so latency does not tell
  known from unknown addresses.

## Components and interfaces

- `auth`: `OTTMagicLink` and `OTTEmailCode` kinds (no schema change: `kind` is free text);
  `Service.IssueEmailCode` and `Service.VerifyEmailCode` for the salted, attempt-limited code
  (an optional `auth.EmailCodeAuthenticator` capability the root type-asserts, like
  `ExternalAuthenticator`); no new store port.
- Root `identity`: `WithEmailSignIn(EmailSignInConfig)`,
  `RequestMagicLink`, `FinishMagicLink`, `RequestEmailCode`, `FinishEmailCode`, `FlowMagicLink`
  and `FlowEmailCode` for the per-flow limits, the composer capability and its defaults,
  `EmailSignInConfig.MagicLinkTTL`, `EmailCodeTTL`, `EmailCodeLength` and `EmailCodeMaxAttempts`.
- `identitytest`: the recording `Mailer` already captures the mail; helpers to read the link token
  and the code out of the last message.
- `identitygin` (separate repo, not in this change): four routes, `ErrRateLimited` already tracked,
  and the answers for the new failures.

Build order, one commit each: the kinds and the salted code in `auth`; `AuthenticateExternal`
reuse and the pending-user claim shared with OAuth; the composer capability and its defaults;
the magic-link use cases; the email-code use cases; limits, config validation and `identitytest`
helpers; docs.

## Risks

- Account enumeration — one answer for every address, the limit charged before the lookup, the
  attempt counter keyed on the address not the user, and async mail for the timing.
- Guessing a six-digit code — salted per-user hash, attempts counted before the check, lockout and
  revocation, short TTL.
- Locking someone out of the code flow by guessing wrongly on their address — a known cost of an
  attempt limit keyed on the address; the password and the magic link are unaffected, and the lock
  expires with the limiter's window.
- Mail bombing an address — the per-address flow limit; the volume limit stays at the HTTP layer.
- Login CSRF with a link opened on another device (an attacker sends the victim a link for the
  attacker's own account) — accepted in this version, because opening the link on a phone to sign
  in on a laptop is what the flow is for; a same-browser option is listed under open questions.
- Pre-registration takeover — the pending-user claim clears the password and sessions.
- A leaked mail archive — single use, short TTL, and the token is stored only as a hash.
- Spam from an open sign-in mail endpoint — off by default, and the flows only mail addresses that
  have an account.

## Decisions

Settled on 2026-10-27 with the owner; every proposal above was accepted:

- Both flows are built, independent of each other.
- Neither creates accounts in this version (existing accounts only); `AllowSignUp` is left for
  when a consumer asks.
- A pending user who proves control of the address is claimed (password and sessions cleared),
  as in OAuth.
- No same-browser binding for the magic link, accepting the login-CSRF trade-off for cross-device
  use; an optional binding is a later item.
- A flow is enabled with `WithEmailSignIn`, and `New` fails (`ErrEmailSignInConfig`) when the
  composer cannot build the messages.
- **Every interval and count is configurable**, none is a constant. `EmailSignInConfig` carries
  `MagicLinkTTL` (default 15 minutes), `EmailCodeTTL` (default 10 minutes), `EmailCodeLength`
  (default 6, between `auth.MinEmailCodeLength` and `auth.MaxEmailCodeLength`) and
  `EmailCodeMaxAttempts` (default 5), each defaulted by a constant when zero and rejected by `New`
  when negative or out of range. The lockout window of the code flow is the window of the
  `AttemptLimiter` the service is wired with, so it is configured where that limiter is built
  (`auth/valkey`, `auth/memory`), and the per-address request limits are the `FlowMagicLink` and
  `FlowEmailCode` limiters, each built with `ratelimit.PerWindow`.

## Out of scope

- Creating accounts from a sign-in request.
- A same-browser binding for the link.
- The routes and the answers for the new failures: `identitygin`, tracked in the backlog.
- Hooks beyond `AfterLogin`.
