---
adr: 4
status: accepted
date: 2026-10-27
project: identity
---

# OAuth sign-in: server-held state, a browser binding, no 2FA bypass, sign-up off by default

## Context

[ADR 0002](0002-accounts-table-for-federated-sign-in.md) decided where an external identity is
stored and when it links to a user. It left open how the sign-in itself is carried out and what
a provider login is allowed to do. The [identitygin audit](../reviews/2026-10-27-identitygin-audit.md)
added the constraints that matter:

- The cookies are `SameSite=Strict`, so the browser does not send them on the cross-site return
  navigation from a provider. The callback cannot identify anyone from a session cookie.
- `identity` takes no request-supplied URL today, and an OAuth flow is the first to need one (the
  destination after login).
- A ceremony id alone does not tie a callback to the browser that started the flow, which is the
  login-CSRF case: an attacker starts a flow and gets a victim's browser to finish it.
- Registration is controlled by the consumer (invitations, a domain, a `BeforeRegister` hook),
  and a provider is a second way in.

## Options considered

- **State carried by the caller, signed (as WebAuthn still allows)** — no server storage, but
  replayable until it expires, and it needs the signing keys and their rotation.
- **State held by the server in the `CeremonyStore`, opaque and single-use** — one more store
  lookup, no signature to rotate, and a replay is impossible.
- **Bind the callback to the browser with the session cookie** — not available: `SameSite=Strict`
  drops it on the return, and loosening it for the whole session is the wrong trade.
- **Bind it with a dedicated short-lived `Lax` cookie** — the one cookie that has to survive the
  cross-site return, and nothing else rides on it.
- **Create the account on first provider login by default** — convenient, and it opens
  registration without the consumer having decided to.
- **Treat a provider login as a full authentication, skipping TOTP** — fewer prompts, and a
  second factor the user turned on stops protecting the account.

## Decision

1. OAuth state is server-held: the `state` sent to the provider is the id of a `CeremonyStore`
   ceremony (random, single-use, with a TTL) holding the provider, `nonce`, PKCE verifier, the
   validated return URL and, for linking, the signed-in user. OAuth requires a `CeremonyStore`
   and does not support the caller-held mode.
2. The callback is bound to the browser by a random binding token returned from the begin step.
   The ceremony stores its hash and the finish step requires the token back. `identity` only
   produces and checks the token; the HTTP adapter carries it in a short-lived `SameSite=Lax`,
   `HttpOnly`, `Secure`, `__Host-` cookie.
3. The return URL is validated when the flow begins, as a relative path or as an origin that
   exactly matches a configured trusted origin, stored in the ceremony and returned from the
   finish step. It is never read from the callback request. The provider `redirect_uri` is fixed in
   configuration.
4. A provider login is a first factor. A user with TOTP enabled gets the same second-factor step
   a password login gets; it never bypasses 2FA.
5. Creating an account from a provider login is off by default (`AllowSignUp`), so enabling OAuth
   does not open registration. When it is on, the `BeforeRegister` hooks run for the provider
   path with the provider's email and name, so one rule covers both doors, and `AfterRegister`
   fires when the account is created.
6. Only a provider-verified email links or creates an account (ADR 0002 §5); anything else stops
   with a not-linked error until a signed-in user links explicitly.
7. Provider tokens are not stored by default; when a consumer enables it they are sealed with the
   versioned `SecretBox`.

## Consequences

- The C8 `CeremonySigningKey` versions are not used by OAuth; the `SecretBox` versions are, for
  stored tokens.
- Every deployment that turns OAuth on needs a `CeremonyStore` (the Valkey and in-memory ones
  exist) and an HTTP layer that sets and reads the binding cookie, which is `identitygin` work.
- A consumer that wants "sign in with Google" for new users sets `AllowSignUp` explicitly, and its
  `BeforeRegister` rules apply to them.
- The sign-up and 2FA decisions are policy, not mechanism: revisit them only if a consumer needs
  a provider that already enforces its own second factor, and then as an explicit per-provider
  option, never as a default.
- The binding cookie is the only new cookie; its attributes and prefix belong with the other
  cookie findings in the audit.
