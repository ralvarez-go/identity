# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.15.0] - 2026-12-18

### Added
- `PathAssetLinks`, `AssetLinksNamespace`, typed `AssetLinkRelation` enum,
  `AssetLinkStatement`, `AssetLinkTarget`, and `AssetLinksHandler` to serve
  `/.well-known/assetlinks.json` (or `404` JSON when unconfigured).

## [0.14.0] - 2026-12-18

### Changed
- `RequireAuth` answers 503 for a failure that wraps `auth.ErrUnavailable` — the authentication backend is down —
  instead of folding it into the 500 `WithInternalError` path. The 503 answers before `WithInternalError` runs, so an
  app that overrode the hook to recognize outages (ralvafi, repuestos-edge) can drop the override.

## [0.13.0] - 2026-12-07

### Added
- An access token too large for one cookie is split over two, `<name>` and `<name>.1`, so ML-DSA-65 tokens work in
  browsers (identity ADR 0013). `Cookies.AccessToken` reads it back; application code that read the access cookie itself
  must use it. `Cookies.CheckAccessToken` and `ErrAccessTokenTooLarge` report a token that does not fit two cookies,
  which is no longer written.

### Changed
- `Set`, `SetAccess`, `Clear` and `ClearAccess` also write or expire `<name>.1`.

## [0.12.0] - 2026-12-07

### Security
- **BREAKING: passkey registration needs a fresh session.** `PasskeyRoutes.Register` requires its `Enrollment` to
  implement `PasskeyFreshEnrollment` (identity after `v3.6.0`) and fails with `ErrRoutesConfig` otherwise. A stale session
  is a 401.
- `RequireAuth` answers a personal access token refused by the application entry gate (`auth.ErrNotMember`) with 401.

## [0.11.0] - 2026-11-10

### Added
- `flows/`: the Gin adapter for the identity sign-in routes (login, 2FA, passkey, refresh, logout, password reset and
  PATs), moved from `identityclient/rest`. The route constants, DTOs and handler bodies are unchanged; it drives
  `identityclient`'s Connect client and shares this module's cookies, claims and error mapping. `identityclient` 0.20.0
  removes the old package.

## [0.10.0] - 2026-11-07

### Added
- `AbortError` sends the lockout's own remaining window as `Retry-After`: when the error is an `identityauth.LockedOutError`
  (identity `v3.3.0`), the header carries that value instead of the configured fallback, so a throttled sign-in says exactly
  how long to wait. Needs identity `v3.3.0`.
- `RequirePermissionWith` narrows a credential to its scopes: a personal access token created with permission scopes
  (`auth.Claims.Scopes`) passes only for the codes it lists, even when its owner holds more. An empty scope list (a session token,
  or a PAT created without scopes) narrows nothing, as before. Needs identity `v3.1.0`.
- `HostApplication`, `HostMap` and `HostMap.Middleware`: the host → application
  map a multi-pool deployment serves. `NewHostMap` validates it (every entry names
  its host, application id, code and pool; hosts are unique once normalized; the
  map is never empty), and the middleware puts the application and its pool on
  the request context (`scope.WithApplication`, `scope.WithPool`) before the
  routes, so login, refresh, magic link, passkey and the PAT path resolve the user
  inside the right pool and application. A host the deployment does not declare is
  answered 404 and never falls back to the default pool. The `ApplicationSource`
  port, the S1 `StaticApplicationSource` and `NewHostMapFromSource` build the same
  map from host + application-id declarations; `identitygin` never reads the
  database.
- The sign-in body's `user` carries `must_change_password`. It is set when
  identity's background breach re-check (`WithPasswordRecheck`) found the stored
  password weak: the client sends the user through the password change before
  anything else.
- `TrustedDeviceRoutes`: `GET /trusted-devices` lists the signed-in user's
  remembered devices (no token hash) and `DELETE /trusted-devices/:id` revokes
  one. Mount behind `RequireAuth` and `RequireSession`.

- `SetClaimsForTest(c, claims)`: the seam a test uses to run a handler or a
  middleware downstream of `RequireAuth` without a real credential. It replaces
  the removed `ContextClaimsKey` and is never for production code.

- Map `auth.ErrChallengeRequired`, the login step-up challenge, to 428
  Precondition Required: a client gets a status it can tell apart from a bad
  credential (401), a refusal (403) and a rate limit (429), and retries with a
  fresh proof. Needs an identity release with `WithStepUp`. The password login
  route is the application's, so read the proof there and call
  `LoginWithChallenge`.
- `PasskeyRoutes`: passkey management for the signed-in user. `POST
  /passkeys/registration` answers the `navigator.credentials.create()` options
  and a ceremony, `POST /passkeys/registration/finish` takes
  `{"ceremony","credential"}` and answers 204, `GET /passkeys` lists
  `{"passkeys":[{"id","created_at","transports"}]}` (never the public key or the
  sign counter) and `DELETE /passkeys/:id` answers 204. Mount it behind
  `RequireAuth`, `RequireSession`, `RejectImpersonation` and `RequireSameOrigin`;
  deleting the last way in is a 409. `PasskeyEnrollment` and
  `PasskeyManagement` are the two service slices behind it, and the login finish
  now shares the `passkeyOptionsBody`/`passkeyCredentialBody` wire types.
- `PasskeyLoginRoutes`: the usernameless passkey sign-in. `POST /passkey/login`
  answers the assertion options and a single-use ceremony; `POST
  /passkey/login/finish` takes the ceremony and the credential and answers like
  the other sign-ins (session cookies and the user). Needs an identity release
  with `BeginDiscoverableWebAuthnLogin` and credentials registered as
  discoverable.
- `EmailChangeRoutes`: `POST /email-change` (`RegisterRequest`, behind
  `RequireAuth`; needs a fresh session, an impersonation token is refused) and
  `POST /email-change/confirm` (`RegisterConfirm`, public; ends every session
  and clears this browser's cookies).
- `ImpersonationRoutes`: `POST /impersonate` (`RegisterStart`) writes the
  impersonation token as the access cookie and leaves the administrator's
  refresh cookie; `DELETE /impersonate` (`RegisterEnd`) revokes the token and
  clears the access cookie, so the next refresh restores the administrator.
  `Cookies.SetAccess` and `Cookies.ClearAccess` write and expire only that cookie.
- `RejectImpersonation` refuses an impersonation token (claims with an `Actor`,
  the `act` claim) with a 403; mount it on the routes identity can only guard by
  user id (password change, TOTP, passkeys). `ErrorProblem` maps
  `auth.ErrImpersonated` and `auth.ErrImpersonationDenied` to 403 and
  `auth.ErrNotImpersonating` to 409.
- `Cookies.RefreshPrefix` names the refresh cookie `__Secure-refresh_token`
  (opt-in; `Cookies.RefreshName`, `Cookies.RefreshToken`). `Clear` also
  expires the unprefixed name. Turning it on signs everyone out once.
- `SameOriginGroup(parent, path, cfg)` returns a group with `RequireSameOrigin`
  mounted, for refresh and logout routes that run without `RequireAuth`.
- `TrustProxies(engine, proxies...)` sets the proxies whose forwarding headers
  the engine believes and refuses an invalid entry or one that trusts every
  address. `CheckTrustedProxies(engine)` probes the engine with a spoofed
  `X-Forwarded-For` and returns `ErrTrustedProxies` when it is believed, which
  is gin's default; call both at startup. No proxy ranges are shipped: they
  change, and only the deployment knows its own.
- `AccountRoutes`: `GET /accounts` and `DELETE /accounts/:id` for the signed-in
  user's linked accounts, on top of `LinkedAccounts` and `UnlinkAccount`.
- `OAuthRoutes`: the browser side of OAuth sign-in and linking.
  `RegisterSignIn` mounts `GET /oauth/:provider` and
  `GET /oauth/:provider/callback`; `RegisterLink` mounts
  `POST /oauth/:provider/link` behind `RequireAuth`. The binding cookie is
  `__Host-oauth_binding` (HttpOnly, SameSite=Lax, Secure, 10 minutes; plain
  name without `Secure` for development). The callback always redirects: to
  the flow's `return_to` or `SuccessURL`, to `TwoFAURL` with the pre-auth
  token in the URL fragment, or to `ErrorURL?error=<code>` (the `OAuthErr...`
  constants).
- `EmailSignInRoutes`: opt-in routes for the magic-link and email-code sign-in
  (`/magic-link`, `/magic-link/verify`, `/email-code`, `/email-code/verify`).
  A flow is mounted when its service is set. Requests answer 202 for every
  address; a finish sets the session cookies, or returns the pre-auth token
  of a user with TOTP. The link is finished with a POST so a mail scanner
  cannot spend it. Bodies are strict JSON, bounded to 4 KiB.
- `ErrorProblem` and `AbortError` map the errors of the newer identity flows:
  `identity.ErrRateLimited` is a 429 whose `Retry-After` comes from the
  error's own `RetryAfter` (`WithRetryAfter` stays the fallback);
  `auth.ErrStaleSession` is a 401; the OAuth sentinels are 400, 401, 403, 404
  or 422 (`auth.ErrPasswordBreached` and `auth.ErrPasswordDenied` are 422); `auth.ErrTokenRotated` (a refresh token rotated a moment ago, see identity's `RefreshReuseGrace`) is a 401 the client retries; `auth.ErrAccountAlreadyLinked` and `auth.ErrLastSignInMethod` are
  409; `auth.ErrAccountNotFound` is a 404.

### Changed
- **Breaking:** the module path is `go.ralva.dev/identitygin` (was `go.ralvarez.dev/identitygin`); every import changes. The old host keeps serving the earlier tags. Minor bump.

- **Breaking:** `Tenant`, `Tenants`, `NewTenants` and `Tenants.Tenant` are renamed to
  `HostApplication`, `HostMap`, `NewHostMap` and `HostMap.Lookup`; `ErrTenants` is
  `ErrHostMap`. The map is host → application, not a business tenant, and `identitygin` never
  reads the database: `ApplicationSource`, `HostRef`, `NewHostMapFromSource` and the S1
  `StaticApplicationSource` build it.
- **Breaking:** `ContextClaimsKey` and `ContextMethodKey` are removed.
  `RequireAuth` no longer writes them, and `Claims` reads only the typed key, so
  an unrelated middleware cannot seed or spoof the claims or the method with a
  string. A test that did `c.Set(identitygin.ContextClaimsKey, claims)` calls
  `identitygin.SetClaimsForTest(c, claims)` instead (finance and finance-bus).
- `Audit` attributes a request made under an impersonation token to the
  administrator (`Claims.Actor`) and records the user in the detail
  `impersonating`; it used to name the user. Ordinary sessions are unchanged.
- `task check` passes again: the error rule table uses keyed literals, so
  betteralign can reorder `errorRule`. Go 1.27.3 is pinned in `mise.toml`.
- `RequireSameOrigin` drops a default port (`:443` for https, `:80` for http)
  from the allowed origins and from the request's `Origin`, so
  `https://app.example.com:443` matches what browsers send.
- `Cookies.Validate` logs a warning (not an error) for a `Domain` without
  `HostPrefix`: such cookies are sent to and can be overwritten by every
  sibling subdomain.
- **Behavior change:** the cookies are `Secure` by default. A new
  `Cookies.Insecure` is the explicit opt-out for local HTTP development;
  `Secure` still works and is now redundant. Configs that left `Secure` off
  (or set it from a development flag) must set `Insecure` instead, or the
  browser will not send the cookies over plain HTTP. `Validate` rejects
  `Secure` with `Insecure`, and `Partitioned` or `HostPrefix` with
  `Insecure`; new `Cookies.Secured()` reports the effective value.
- The insecure-cookie warning reads the scheme from the connection
  (`Request.TLS`), no longer from the client-sent `X-Forwarded-Proto`.
- Needs an identity release that has `identity.ErrRateLimited` and the OAuth
  and account sentinels (unreleased at the time of writing).

## [0.7.0] - 2026-10-31

### Changed
- **Breaking:** the module path is `go.ralvarez.dev/identitygin` (was `github.com/ralvarezdev/identitygin`); every import changes. Minor bump.

## [0.6.0] - 2026-10-16

### Added

- `auth.ErrUnavailable` maps to a 503 problem, so a verifier whose
  revocation check cannot run answers retry rather than a credential
  failure.

### Changed

- Require identity v2.7.1.

## [0.5.0] - 2026-10-14

### Changed

- **Breaking:** built on `github.com/ralvarezdev/identity/v2` (v2.0.0). The exported types that
  come from identity (`auth.Claims`, `pat`, `*identity.Service` in place of `*app.App`) are the
  v2 ones, so consumers must move to identity v2 at the same time.
- Require ginkit v0.16.0.

## [0.4.3] - 2026-10-13

- No functional changes.

## [0.4.2] - 2026-10-13

### Changed

- Require ginkit v0.15.4, identity v1.12.4, restkit v0.13.3 and corekit v0.3.0.

## [0.4.1] - 2026-10-13

### Changed

- Require identity v1.12.2, ginkit v0.15.2 and restkit v0.13.2.

## [0.4.0] - 2026-10-11

### Changed

- Requires identity v1.12.0 (the audit types).

### Added

- `Audit(recorder, action, opts...)`: a middleware that records one `identityauth.AuditEvent` per request after the
  handler ran (actor from the claims or `SetAuditActor`, target and detail from `SetAuditTarget` and
  `SetAuditDetail`, outcome from the status, `c.ClientIP`, agent and request id). A recording failure is logged and
  never fails the request; a nil recorder is a no-op. Needs identity v1.12.0.
- `AuthMethod(c)` with `MethodNone`, `MethodSession` and `MethodPAT` (`ContextMethodKey`): how the request authenticated.
- `RequireSession(opts...)`: 403 for PAT-authenticated requests (password change, PAT management).
- `WithInternalError`, `WithForbidden`, `WithLogger`, `WithAccessCookieName`, `WithBearerSession`, `WithRetryAfter`,
  `WithErrorMapper` options.
- `WithProblem()`: opt-in RFC 9457 (`application/problem+json`) default error responses through `ginkit.AbortProblem`.
- `ErrorProblem(err)` and `AbortError(c, err, opts...)`: translate identity sentinels to statuses
  (429 with optional `Retry-After`, 401, 403, 404, 409, 422, sanitized 500).
- `RequireSameOrigin(SameOriginConfig, opts...)`: opt-in CSRF guard for cookie-authenticated unsafe requests
  (`Sec-Fetch-Site` / `Origin`; bearer-authenticated requests pass).
- `Cookies.Partitioned`, `Cookies.HostPrefix` (`__Host-` access cookie), `Cookies.AccessName()`, `Cookies.Validate()`,
  `Cookies.Logger`; `Cookies.Set` warns when Secure is off on an HTTPS request.
- Dependencies on `ginkit` v0.9.1 and `restkit` v0.9.2.

### Changed

- `RequireSameOrigin`: the Bearer exemption now applies only to requests `RequireAuth` actually authenticated from the
  `Authorization` header (a PAT, or a session JWT under `WithBearerSession`). A bare `Authorization: Bearer` header on a
  request `RequireAuth` has not authenticated (for example refresh/logout cookie routes) no longer skips the check and
  gets a 403 when the browser signals cross-site. Behaviour-visible; mount the guard after `RequireAuth`.
- Bearer parsing splits on any whitespace (`Bearer\ttok`, double spaces); a malformed Bearer header (no token, extra
  fields) stays authoritative and is rejected. Only the first `Authorization` header is used. Behaviour-visible.
- `RequireAuth` also stores claims, method and the bearer flag under unexported typed context keys. `AuthMethod` reads
  only the typed key, so `c.Set(ContextMethodKey, ...)` from other middleware no longer forges a method
  (behaviour-visible). `Claims` prefers the typed key and falls back to `ContextClaimsKey`, which existing
  consumers (tests, legacy middleware) still seed with `c.Set`; the string constants stay exported.
- README: trusted-proxy note for `DeviceInfo` (`c.ClientIP()` honours `X-Forwarded-For` from any client unless the app
  calls `engine.SetTrustedProxies`).
- The `Authorization` Bearer scheme is matched case-insensitively (RFC 9110).
- Bump identity to v1.7.2.

### Fixed

- `RequireAuth` no longer turns infrastructure failures (database or Valkey outage) into 401: only rejected
  credentials are 401, anything else is logged and answered with a 500 (`WithInternalError`). Behaviour-visible.
- `Cookies.Set`/`Clear` now go through `http.SetCookie`; the wire format is unchanged.

## [0.3.3] - 2026-09-30

### Changed

- Require identity v1.10.0

## [0.3.2] - 2026-09-30

### Changed

- Require identity v1.9.0, ginkit v0.11.0 and restkit v0.10.1

## [0.3.1] - 2026-09-30

### Fixed

- Limit the CSRF bearer exemption to bearer-authenticated requests

## [0.3.0] - 2026-09-30

### Added

- Add the auth method, session guard, error mapping, CSRF guard and cookie prefixes

### Changed

- Require identity v1.8.0, ginkit v0.10.0 and restkit v0.10.0

## [0.2.1] - 2026-09-30

### Changed

- Require Go 1.27.1 and golangci-lint 2.14.0; make the golangci config valid against the v2 schema.

### Added

- `CLAUDE.md` with purpose, layout and house rules.

## [0.2.0] - 2026-09-30

### Added

- `DeviceInfo(c)`: user agent and client IP as `auth.DeviceInfo`.
- `RequirePermission` and `RequirePermissionWith` with `PermissionResolver` and `PermissionConfig`.

### Changed

- Bump identity to v1.7.0.

## [0.1.3] - 2026-09-29

### Changed

- Bump identity to v1.6.2.

## [0.1.2] - 2026-09-29

### Changed

- Bump identity to v1.6.1 and quic-go to v0.59.1.

## [0.1.1] - 2026-09-29

### Added

- `GOPRIVATE` setup and a `deps:check` task.

### Changed

- Bump identity to v1.6.0.

## [0.1.0] - 2026-09-29

### Added

- Initial gin adapter for identity: `RequireAuth` (PAT bearer or access-token cookie), `Claims`, `WithUnauthorized`,
  `Cookies` (`Set`/`Clear`) and `RefreshToken`.

[Unreleased]: https://github.com/ralvarezdev/identitygin/compare/v0.6.0...HEAD
[0.1.0]: https://github.com/ralvarezdev/identitygin/releases/tag/v0.1.0
[0.1.1]: https://github.com/ralvarezdev/identitygin/compare/v0.1.0...v0.1.1
[0.1.2]: https://github.com/ralvarezdev/identitygin/compare/v0.1.1...v0.1.2
[0.1.3]: https://github.com/ralvarezdev/identitygin/compare/v0.1.2...v0.1.3
[0.2.0]: https://github.com/ralvarezdev/identitygin/compare/v0.1.3...v0.2.0
[0.2.1]: https://github.com/ralvarezdev/identitygin/compare/v0.2.0...v0.2.1
[0.3.0]: https://github.com/ralvarezdev/identitygin/compare/v0.2.1...v0.3.0
[0.3.1]: https://github.com/ralvarezdev/identitygin/compare/v0.3.0...v0.3.1
[0.3.2]: https://github.com/ralvarezdev/identitygin/compare/v0.3.1...v0.3.2
[0.3.3]: https://github.com/ralvarezdev/identitygin/compare/v0.3.2...v0.3.3
[0.4.0]: https://github.com/ralvarezdev/identitygin/compare/v0.3.3...v0.4.0
[0.4.1]: https://github.com/ralvarezdev/identitygin/compare/v0.4.0...v0.4.1
[0.4.2]: https://github.com/ralvarezdev/identitygin/compare/v0.4.1...v0.4.2
[0.4.3]: https://github.com/ralvarezdev/identitygin/compare/v0.4.2...v0.4.3
[0.5.0]: https://github.com/ralvarezdev/identitygin/compare/v0.4.3...v0.5.0
[0.6.0]: https://github.com/ralvarezdev/identitygin/compare/v0.5.0...v0.6.0
