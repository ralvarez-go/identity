---
status: active
project: identity
date: 2026-10-27
related: [adr/0004-oauth-sign-in-trust-model.md, adr/0002-accounts-table-for-federated-sign-in.md, plans/2026-10-26-better-auth-adoption.md, reviews/2026-10-27-identitygin-audit.md, changes/2026-10-27-key-versions.md, changes/2026-10-27-flow-limits.md, changes/2026-10-27-hooks.md]
---

# OAuth/OIDC relying party (B1)

Sign in, and sign up, with an external provider through the authorization-code flow with PKCE.
The trust decisions (server-held state, the browser binding, no 2FA bypass, sign-up off by default)
are in [ADR 0004](../adr/0004-oauth-sign-in-trust-model.md); this document is how they are built.
Off by default: nothing changes until `identity.WithOAuth` is passed to `New`. Explicit linking by
a signed-in user, unlinking and the last-method guard are B2; this design leaves them room and
does not build them.

## Approach

Two use cases on `*identity.Service`, mirroring the WebAuthn begin/finish pair:

1. `BeginOAuth(ctx, provider, opts)` creates a server-held ceremony (`auth.CeremonyStore`) holding
   the provider, `nonce`, the PKCE verifier, the validated `ReturnTo` and, for B2, the signed-in
   user id. It returns the provider URL and a random **binding token**. The `state` sent to the
   provider is the ceremony id: opaque, random, single-use, with a TTL. There is nothing to sign,
   so OAuth needs a `CeremonyStore` and refuses to start with the caller-held mode WebAuthn still
   tolerates.
2. `FinishOAuth(ctx, provider, code, state, binding, device)` takes the ceremony (single use),
   checks the binding token, exchanges the code, validates the ID token (signature, issuer,
   audience, expiry, `nonce`), then resolves the user:
   - the `(provider, subject)` account exists: sign that user in;
   - else, the provider asserts a **verified** email:
     - no user with that email: only with `AllowSignUp` (default false, otherwise
       `ErrOAuthSignUpDisabled`). The `BeforeRegister` hooks run first with the provider's email
       and name, so a rule such as "only `@example.com`" holds for both doors; then create the
       user (empty password hash, name from the provider), mark it verified, link, sign in, and
       fire `AfterRegister`;
     - an `active` user: link and sign in (ADR 0002 §5);
     - a `pending` user: clear its password hash, revoke its sessions, verify it, link, sign in
       (the pre-registration takeover guard, ADR 0002 §5);
     - a suspended user: `auth.ErrUserInactive`;
   - else (no email, or not verified): refuse with `ErrOAuthAccountNotLinked`. Linking then needs
     a signed-in user, which is B2.

   Signing in goes through a new `auth.Service` method (`AuthenticateExternal(ctx, userID,
   device)`) that applies what `Authenticate` applies after the password: an inactive or disabled
   account is refused, and a user with TOTP enabled gets `NeedsTwoFA` and a pre-auth token, so a
   provider login is a first factor, not a way around 2FA. `AfterLogin` fires as for a password.

Decisions that came out of the [identitygin audit](../reviews/2026-10-27-identitygin-audit.md) and
how they land:

- **The callback cannot rely on the session cookie.** Cookies are `SameSite=Strict`, so the
  browser does not send them on the return navigation. The user id for B2 and everything else
  comes from the server-held ceremony, not from a cookie.
- **Login CSRF still needs a browser binding.** A ceremony id alone does not stop an attacker from
  starting a flow and getting a victim's browser to finish it (the victim ends up signed in as the
  attacker). `BeginOAuth` therefore returns a random binding token; the ceremony stores its hash,
  and `FinishOAuth` requires the token back. The adapter sets it in a short-lived
  `SameSite=Lax`, `HttpOnly`, `Secure`, `__Host-` cookie, which is the one cookie that must
  survive the cross-site return. `identity` stays framework-free: it only produces and checks the
  token. This refines the audit note, which said the state could carry everything.
- **No request-supplied URL is trusted.** `ReturnTo` is accepted as a relative path (one leading
  `/`, not `//`, no scheme, no backslash) or as an absolute URL whose origin is an exact match in
  `OAuthConfig.TrustedOrigins`; anything else is `ErrOAuthReturnToNotTrusted`. It is validated at
  Begin, stored in the ceremony and returned from Finish, never read from the callback request.
  The provider `redirect_uri` is fixed in configuration, never taken from a request.
- **The new flow ships with its limit.** `FlowOAuthCallback` joins the per-flow limits, see the
  open question on its key.

Provider tokens are not stored. With `OAuthConfig.StoreTokens` they are sealed with the
`SecretBox` into `Account.SealedTokens`; enabling it without a box fails at `New`. The key
versions from C8 apply, so rotating the box does not strand them.

## Components and interfaces

- `auth` slice, ports and types only:
  - `auth.OAuthProvider`: `ID() string`, `AuthCodeURL(state, nonce, challenge, redirectURI)
    string`, `Exchange(ctx, code, verifier, redirectURI, nonce) (OAuthIdentity, error)`, the
    last one validating the ID token.
  - `auth.OAuthIdentity`: `Subject`, `Email`, `EmailVerified`, `Name`, optional `Tokens`.
  - `auth.Service.AuthenticateExternal`, and the ceremony kinds for OAuth.
  - Errors in the style of Better Auth's catalogue: `ErrOAuthStateInvalid` (unknown, expired,
    used, wrong binding), `ErrOAuthProviderUnknown`, `ErrOAuthExchangeFailed` (wrapping the
    cause, never shown to the client), `ErrOAuthAccountNotLinked`, `ErrOAuthSignUpDisabled`,
    `ErrOAuthReturnToNotTrusted`.
- Adapter `auth/oidc`: a generic OIDC provider (issuer discovery, PKCE S256) over
  `golang.org/x/oauth2` and `github.com/coreos/go-oidc/v3`. It is the only package importing
  them. Google and any discovery-capable provider need no more code. GitHub is not OIDC and is
  out of this version.
- Root `identity`: `BeginOAuth`, `FinishOAuth`, `identity.WithOAuth(OAuthConfig)` with
  `Providers`, `RedirectURL`, `TrustedOrigins`, `AllowSignUp`, `StoreTokens`, `StateTTL`;
  `New` fails when OAuth is on without `Deps.Accounts` or a `CeremonyStore`. `FlowOAuthCallback`.
- `identitytest`: an in-memory fake `OAuthProvider` so a consumer tests the flow without a
  network.
- `identitygin` (separate repo, follow-up, not in this change): the two routes, the binding
  cookie, and the 429 mapping already in the backlog.

Build order, one commit each: ports, errors and the ceremony; `AuthenticateExternal`; the
`auth/oidc` adapter tested against an `httptest` provider that signs ID tokens; the root use
cases with the resolution table above; limits and `identitytest`; change record and docs.

## Risks

- Account takeover through an unverified email — only a provider-verified email links or creates;
  a missing or unverified one stops at `ErrOAuthAccountNotLinked`.
- Pre-registration takeover (an attacker registers the victim's address with a known password) —
  the pending-user guard clears the password and sessions before linking.
- Login CSRF and code injection — the single-use ceremony, PKCE and the binding token together.
- Open redirect — `ReturnTo` is validated at Begin and never read from the callback.
- Mix-up between providers — the provider is part of the ceremony and the callback is checked
  against it; the issuer is checked against the configured one.
- Error text leaking provider details — `ErrOAuthExchangeFailed` wraps the cause for logs only.
- A provider outage — the use case returns `ErrOAuthExchangeFailed`; nothing falls back to a
  weaker path.
- A new dependency pair (`oauth2`, `go-oidc`) — confined to `auth/oidc`, enforced by
  `internal/archtest`; checked with `govulncheck`.

## Decisions

Settled on 2026-10-27 with the owner, and recorded in [ADR 0004](../adr/0004-oauth-sign-in-trust-model.md):

- **Libraries:** `golang.org/x/oauth2` and `github.com/coreos/go-oidc/v3`, confined to `auth/oidc`.
- **`FlowOAuthCallback` key:** a global cap per provider on outbound code exchanges. The use
  case sees no trustworthy client IP and no subject before the exchange, so a per-subject key
  protects nothing; per-IP limiting stays at the HTTP layer. The budget protects the provider
  relationship and the service's outbound calls, not an account.
- **2FA:** a provider login never skips it.
- **Sign-up:** `AllowSignUp` is false by default, and `BeforeRegister` runs on the provider path
  when it is on.

## Out of scope

- Explicit linking by a signed-in user, unlinking and the last-method guard: B2. The ceremony
  already carries an optional user id for it.
- GitHub and other non-OIDC providers: a separate adapter when a consumer needs one.
- The routes, the binding cookie and the 429 mapping: `identitygin`, tracked in the backlog.
- Enterprise SSO (SAML, SCIM): phase E.
