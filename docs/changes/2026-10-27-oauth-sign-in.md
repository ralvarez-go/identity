---
status: done
project: identity
date: 2026-10-27
related: [adr/0004-oauth-sign-in-trust-model.md, designs/2026-10-27-oauth-relying-party.md, adr/0002-accounts-table-for-federated-sign-in.md, backlog/identity.md]
---

# OAuth/OIDC sign-in (B1)

## Why

Every sign-in method `identity` had ended in a password, a passkey or a PAT. Consumers
asked for "sign in with Google". ADR 0002 gave external identities a table and a linking
policy; ADR 0004 decided how the flow is carried out and what it may do. This is the
implementation.

## What changed

- `identity.WithOAuth(OAuthConfig)` enables two use cases:
  - `BeginOAuth(ctx, provider, returnTo)` returns the provider URL, the `state` and a
    binding token.
  - `FinishOAuth(ctx, provider, code, state, binding, device)` returns an
    `OAuthOutcome`: the `auth.Result` (a `TokenPair`, or `NeedsTwoFA` with a pre-auth token),
    the validated `ReturnTo`, and whether the account was `Created` or `Linked`.
- The state is a ceremony in the `CeremonyStore`, single-use with a TTL
  (`OAuthConfig.StateTTL`, default 10 minutes). It holds the provider, nonce, PKCE
  verifier, return URL and the hash of the binding token. A wrong binding, a replay, an
  expired or unknown state, or another provider's state are all
  `auth.ErrOAuthStateInvalid`, and a wrong guess burns the state.
- The return URL is checked when the flow begins: empty, a relative path (one leading
  slash, no `//`, backslash or control characters), or an absolute URL whose origin
  exactly matches `OAuthConfig.TrustedOrigins`. Otherwise
  `auth.ErrOAuthReturnToNotTrusted`. The callback request's URL is never read, and the
  provider `redirect_uri` is fixed in `OAuthConfig.RedirectURL` (`{provider}` is
  replaced by the provider id).
- User resolution in `FinishOAuth`:
  - a linked `(provider, subject)` account signs that user in and records its last use;
  - otherwise a provider-verified email is required (`auth.ErrOAuthAccountNotLinked` when it
    is missing, unverified or not an address);
  - no user with the email: `auth.ErrOAuthSignUpDisabled` unless `AllowSignUp`; with it, the
    `BeforeRegister` hooks run with the provider's email and name, then the account is
    created verified with an empty password hash, and `AfterRegister` fires;
  - an active user: the identity is linked;
  - a pending user: its password hash is cleared and its sessions revoked before it is
    verified and linked, so whoever pre-registered the address with a known password
    cannot inherit the login;
  - any other status: `auth.ErrUserInactive`.
- `auth.Service.AuthenticateExternal` (the `auth.ExternalAuthenticator` capability) signs the
  user in: a disabled or unverified account is refused, and a user with TOTP enabled gets
  `NeedsTwoFA` and a pre-auth token that `CompleteTwoFA` finishes. A provider login never
  skips the second factor. `AfterLogin` fires for a completed sign-in.
- `OAuthConfig.StoreTokens` keeps the provider's tokens sealed with the `SecretBox`
  (`enc:v<N>:`, so the C8 key versions apply) in `Account.SealedTokens`. Off by default.
- `auth/oidc` is the OpenID Connect adapter: issuer discovery, PKCE S256, and ID token
  validation (signature, issuer, audience, expiry, the nonce and a non-empty subject), with
  `email_verified` read as a boolean or as the strings some providers send. It is the only
  package importing `golang.org/x/oauth2` and `go-oidc`.
- `identity.FlowOAuthCallback` joins the per-flow limits: a cap per provider on code
  exchanges, charged once the state and binding check out so a made-up state cannot spend
  it.
- `identitytest.NewOAuthProvider` is an in-memory provider that enforces the PKCE verifier,
  the nonce and the redirect URI, and `Service.OAuthRoundTrip` runs a whole flow.
- `New` validates the configuration and returns `ErrOAuthConfig` for no providers, a
  provider with no id or a duplicate, a missing `Deps.Accounts` or `CeremonyStore`, a
  redirect URL that is not absolute http(s), a trusted origin that is not an origin, or
  `StoreTokens` without a `SecretBox`.

## Impact and migration

Additive and off by default: nothing changes until `WithOAuth` is passed. Enabling it needs
`Deps.Accounts`, a `CeremonyStore` (`Config.AuthExtensions`; the Valkey and in-memory ones
exist) and an HTTP layer that carries the binding token in a short-lived `SameSite=Lax`,
`HttpOnly`, `Secure`, `__Host-` cookie, which is `identitygin` work. New dependencies:
`golang.org/x/oauth2` and `github.com/coreos/go-oidc/v3`, reachable only through `auth/oidc`.

## Not included

- The routes, the binding cookie, and mapping the `ErrOAuth...` errors to responses:
  `identitygin`, tracked in the backlog.
- Linking, unlinking and the last-method guard for a signed-in user (B2).
- GitHub and other providers that are not OpenID Connect: their own adapter when a consumer
  needs one.
- Refreshing stored provider tokens, and updating them on a later sign-in: they are written
  when the account is linked.
- A per-subject limit on the callback: before the exchange there is no subject or
  trustworthy IP, so the limit is per provider.
- `govulncheck` was not run on the new dependencies: it is not installed in this
  environment.
