---
status: done
project: identity
date: 2026-10-27
related: [plans/2026-10-26-better-auth-adoption.md, reviews/2026-10-26-better-auth-comparison.md, backlog/identity.md]
---

# identitygin audit: origins, CSRF, cookies, client IP, email change (C4)

Read `identitygin` at v0.6.0-2-g5d5b1db (read-only; nothing in that repo was changed):
`csrf.go`, `cookies.go`, `auth.go`, `errors.go`, `audit.go`, its README and CHANGELOG, plus
gin v1.12.0 `ClientIP` and the identity use cases the adapter fronts (`account.go`,
`registration.go`, `auth/service_login.go`). The adapter is middleware and cookie helpers only:
it has no handlers, so routes such as login, refresh, logout, OAuth callback and email change
live in each consumer. Findings below say where each belongs.

## Findings

- **Medium (identity, before B1/B2)** The cookies are `SameSite=Strict`, so a browser does not
  send them on the top-level navigation back from an OAuth provider — `cookies.go:112`. The
  callback request therefore cannot know who is signed in from the cookie. Sign-in works (the
  callback sets cookies), but account linking (B2) and any "which user started this" check cannot
  rely on the session cookie; the user and the state must travel in the signed, versioned state
  that C8 just made rotatable. Design B1 and B2 that way and say so in their ADR.
- **Medium (identity)** `RequestEmailChange` accepts a session and nothing fresher, and mails
  only the new address — `account.go:77`. A stolen session can point the account at a mailbox the
  attacker owns, confirm it there and take the account over. `RequireFresh` (A5) now exists, and
  Better Auth also confirms through the current address. Add a fresh-session variant and a notice
  to the old address; the same applies to password change if it is not already gated.
- **Medium (identitygin docs / consumers)** Client IP follows gin's `ClientIP`, and gin's default
  trusts every proxy (`defaultTrustedCIDRs` is `0.0.0.0/0` and `::/0`, gin.go:39), so
  `X-Forwarded-For` from any client sets the IP — `auth.go:462`, `audit.go:88`. The README
  already warns (README.md:67); nothing enforces it. Effect: the IP stored with a session and in
  the audit trail is forgeable, and an app rate limit keyed on `ClientIP` is bypassable. identity's
  own login lockout is keyed on the email (`loginKey`, `auth/service_login.go:16`), so it is not
  bypassed by this, but that key lets anyone lock a known address out (a denial of service on the
  victim). A startup check in identitygin that the engine has trusted proxies configured would turn
  the README note into a guard; the lockout design belongs with C3.
- **Low (identitygin)** The refresh cookie has no name prefix — `cookies.go:133`. `__Host-` needs
  `Path=/`, which the refresh cookie deliberately does not use, but `__Secure-` has no path
  rule and would still stop a plain-HTTP origin or sibling from setting it. Only the access cookie
  gets a prefix, and only under `HostPrefix`, which is off by default.
- **Low (identitygin)** `Secure` is false in the zero value and `Validate` does not require it;
  only a log line warns, and that line decides "HTTPS" from a client-sent `X-Forwarded-Proto` —
  `cookies.go:119`. A deployment that forgets `Secure` sends tokens over HTTP and the warning can
  be silenced by a header-less proxy. Consider making `Secure` the default and plain HTTP an
  explicit opt-out.
- **Low (identitygin)** A `Domain` is accepted without the `__Host-` prefix and `Validate` does
  not flag it — `cookies.go:83`. A cookie scoped to a parent domain is sent to, and can be
  overwritten by, every sibling subdomain (cookie tossing). Document it next to `Domain`, and
  prefer the host-only cookie.
- **Low (identitygin)** Allowed origins match by exact string — `csrf.go:107`. The default port
  (`https://app.example.com:443`) never matches what browsers send, so a configured origin like
  that fails closed and looks like a bug. `normalizeOrigin` could drop `:80`/`:443`. An allowed
  origin is also trusted to make unsafe requests, so a subdomain takeover on one of them defeats
  the guard; list only origins you control.
- **Info (identitygin)** `Sec-Fetch-Site: none` lets an unsafe request pass — `csrf.go:104`.
  Browsers use `none` for navigations the user started themselves, which are GET, so this is not
  reachable cross-site today; it is a rule worth a comment, not a fix.
- **Info (consumers)** `refresh` and `logout` are cookie-authenticated without `RequireAuth`, so
  only `RequireSameOrigin` (and `SameSite=Strict` as a second layer) protects them. The doc says
  so, but nothing makes a consumer mount it; a route-group helper or a README example would.
- **Info (identity)** Confirming an email change answers `409` when the address was taken in
  between — `errors.go:43`. Only the holder of the mailed token can reach that, so it reveals
  nothing to a stranger. Requesting the change answers the same whether or not the address is
  taken (the check happens at confirmation), and `Register` answers the same for an existing
  address (`registration.go:35`): neutral, as intended. The token is not bound to the address it
  was mailed for, a limitation `account.go:74` already records.
- **Not applicable** Open-redirect validation: neither repo takes a redirect or callback URL
  from a request today. The only URL identity builds is the mailed link from
  `LinkEmailComposer.BaseURL`, validated at startup (`ErrInvalidBaseURL`). B1 introduces the
  first request-supplied URL (post-login destination, callback); see the follow-ups.

## Not verified

- The consumers' routes (finance, ralvagym): which mount `RequireSameOrigin`, which set trusted
  proxies, which set `Secure` and `HostPrefix`. The audit covers the library, not the apps.
- CORS: identitygin sets none; whether a consumer allows `Authorization` from other origins, which
  the bearer exemption depends on, was not checked.
- Browser behaviour of `Partitioned` cookies and `Sec-Fetch-*` on older browsers, taken from the
  specs and the code comments, not tested.
- `identityclient` was not audited; it is a gRPC/HTTP client, not a browser-facing surface.

## Follow-ups

- Fresh session and a notice to the old address for email change (and password change if not
  already gated): [backlog item](../backlog/identity.md), P2.
- A trusted-origins and redirect validator in `identity`, so B1 (post-login destination,
  callback) takes a destination only if it is on the list: folded into the B1 item in
  [backlog](../backlog/identity.md).
- B1 and B2 carry user and state in the signed, versioned state, not in a `SameSite=Strict`
  cookie: noted on the B1 and B2 items.
- Findings in `identitygin` (refresh prefix, `Secure` default, `Domain` validation, origin port,
  trusted-proxy guard, a mount helper): not in this repo's backlog. Ask before opening items in
  `identitygin`.
