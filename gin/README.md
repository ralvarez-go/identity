# identitygin

The [gin](https://github.com/gin-gonic/gin) adapter for [`go.ralva.dev/identity`](https://github.com/ralvarezdev/identity): the HTTP glue every app built on identity would otherwise copy. It lives in its own module so identity stays free of any HTTP framework.

---

## Features

- **`HostApplication` / `HostMap`** — the host → application map a deployment serves: `NewHostMap` validates it (host, application id, code and pool; unique normalized hosts), and `HostMap.Middleware` puts the application and its pool on the request context before the routes. `NewHostMapFromSource` builds the same map from host + application-id declarations through an `ApplicationSource`; `StaticApplicationSource` is the S1 source from configuration. `identitygin` never reads the database.
- **`RequireAuth(app, opts...)`** — middleware accepting either `Authorization: Bearer <PAT>` or the access-token cookie. Stores the resolved `auth.Claims` under a typed context key; read it with `Claims(c)`. `*identity.Service` from identity satisfies `Authenticator` directly.
- **`Claims(c)`** — reads those claims back in a handler.
- **`AuthMethod(c)`** — `MethodSession` (cookie) or `MethodPAT` (Bearer PAT), read back in a handler.
- **`RequireSession(opts...)`** — middleware (behind `RequireAuth`) that 403s PAT-authenticated requests; use on `/auth/password`, `POST /pats` and similar.
- **`RejectImpersonation(opts...)`** — middleware (behind `RequireAuth`) that 403s a request carrying an impersonation token (`Claims.Actor` set): mount it on password change, TOTP and passkey routes, which identity guards only by user id.
- **`RequirePermission(app, codes...)`** — middleware (run it behind `RequireAuth`) that answers 403 unless the caller holds every permission code. `RequirePermissionWith(app, PermissionConfig{...}, codes...)` swaps the 401/403/500 responses for the app's own envelope. A permission-lookup failure is a 500, never a grant. `*identity.Service` satisfies `PermissionResolver`.
- **`DeviceInfo(c)`** — the caller's user agent and client IP as the `auth.DeviceInfo` identity records on login/refresh/2FA. Uses `c.ClientIP()`; see Trusted proxies.
- **`RequireSameOrigin(SameOriginConfig{...}, opts...)`** — opt-in CSRF guard for unsafe methods on cookie routes: `Sec-Fetch-Site` same-origin/none, or an `Origin` in `AllowedOrigins`; requests `RequireAuth` authenticated from a Bearer header pass (a bare Bearer header does not). Mount it after `RequireAuth`; refresh/logout routes without `RequireAuth` stay fully protected; CORS must not allow `Authorization` from untrusted origins.
- **`ErrorProblem(err)`, `AbortError(c, err, opts...)`** — map identity sentinels to a status: `ErrLockedOut` 429 (`WithRetryAfter` adds `Retry-After`), `ErrChallengeRequired` 428 (a step-up proof is needed: obtain a fresh one and retry), `identity.ErrRateLimited` 429 with the error's own `Retry-After`, stale session 401, OAuth failures 400/401/403/404/422, linked-account and last-sign-in-method conflicts 409, invalid/expired/revoked/reused token or failed credential 401, inactive 403, not found 404, taken email/code 409, invalid email/PAT name/expiry 422, anything else a sanitized 500. `WithErrorMapper` adds app errors first (identity's too-short-password error has no sentinel).

### Routes

- **`EmailSignInRoutes{MagicLink, EmailCode, Cookies, Options}.Register(group)`** — opt-in magic-link and email-code sign-in: `POST /magic-link` and `/email-code` (`{"email"}`, 202 for every address), `POST /magic-link/verify` (`{"token"}`) and `/email-code/verify` (`{"email","code"}`). Set `MagicLink` and/or `EmailCode` to the `*identity.Service` to mount a flow. A finished sign-in sets the session cookies and answers `{"user"}`, or `{"needs_two_fa":true,"pre_auth_token"}` for a user with TOTP. The mailed link opens a page of your front end that reads the token and posts it, so a mail scanner cannot spend it. Mount `RequireSameOrigin` on the group.
- **`AccountRoutes{Accounts, Options}.Register(group)`** — `GET /accounts` (the user's linked accounts, no tokens) and `DELETE /accounts/:id` (204). Mount behind `RequireAuth`, `RequireSession` and `RequireSameOrigin`. A stale session is a 401, the last sign-in method a 409.
- **`OAuthRoutes{SignIn, Linker, Cookies, SuccessURL, TwoFAURL, ErrorURL}`** — `RegisterSignIn(public)` mounts `GET /oauth/:provider?return_to=` (302 to the provider) and `GET /oauth/:provider/callback`; `RegisterLink(authed)` mounts `POST /oauth/:provider/link` (`{"return_to"}` → `{"url"}`). The binding cookie is `__Host-oauth_binding` (HttpOnly, SameSite=Lax, Secure, short-lived, cleared by the callback). The callback always redirects: to `return_to` or `SuccessURL` with the session cookies set; to `TwoFAURL?return_to=…#pre_auth_token=…` for a user with TOTP (the fragment never reaches a server); to `ErrorURL?error=<code>` on any failure (`OAuthErr...` constants, no error text).
- **`PasskeyLoginRoutes{Service, Cookies, Options}.Register(group)`** — sign-in with a passkey and no email: `POST /passkey/login` returns `{"options","ceremony"}` (pass `options` to `navigator.credentials.get()`), `POST /passkey/login/finish` takes `{"ceremony","credential"}` and answers `{"user"}` with the session cookies. User verification is always required, so there is no second factor step. Mount it on a group with `RequireSameOrigin` and rate-limit it by IP; the credentials must have been registered as discoverable.
- **`PasskeyRoutes{Enrollment, Management, Options}.Register(group)`** — manage the signed-in user's passkeys: `POST /passkeys/registration` returns `{"options","ceremony"}` (pass `options` to `navigator.credentials.create()`), `POST /passkeys/registration/finish` takes `{"ceremony","credential"}` and answers 204, `GET /passkeys` lists `{"passkeys":[{"id","created_at","transports"}]}` (never the public key or the signature counter) and `DELETE /passkeys/:id` answers 204. Mount it behind `RequireAuth`, `RequireSession`, `RejectImpersonation` and `RequireSameOrigin`: adding or removing a passkey changes how the account signs in. Deleting the last way in is a 409.
- **`EmailChangeRoutes{Service, Cookies, Options}`** — `RegisterRequest(authed)` mounts `POST /email-change` (`{"new_email"}` → 202; a stale session is a 401, an impersonation token a 403) and `RegisterConfirm(public)` mounts `POST /email-change/confirm` (`{"token"}` → 204, clears the cookies because every session ends).
- **`ImpersonationRoutes{Service, Cookies, Options}`** — `RegisterStart(group)` mounts `POST /impersonate` (`{"user_id","reason"}`): gate the group with `RequireAuth`, `RequireSession`, `RequireSameOrigin` and a `RequirePermission` of your choosing; it writes the impersonation token as the access cookie (the body carries no token) and keeps the administrator's refresh cookie. `RegisterEnd(group)` mounts `DELETE /impersonate`, behind `RequireAuth` and `RequireSameOrigin`: it revokes the token and clears the access cookie, and the administrator's next refresh brings their own session back (a refresh while impersonating ends it too). Behind `Audit`, a request made under the token is recorded with the administrator as actor and the user in the detail `impersonating`.

### Cookies

- **`Cookies{...}`** — `Set` writes the access/refresh cookies (HttpOnly, SameSite=Strict); `Clear` expires them.
- **`RefreshToken(c)`** — the raw refresh token from its cookie.
- **`Cookies.Validate()`** — startup check: `Secure` with `Insecure`, `Partitioned` or `HostPrefix` with `Insecure`, and `HostPrefix` with a `Domain` are rejected. Cookies are `Secure` unless `Insecure` is set (local HTTP development only); `Set` logs a warning when `Insecure` is on for a request that arrived over TLS (read from the connection, never from `X-Forwarded-Proto`).
- **`Cookies.RefreshPrefix`, `Cookies.RefreshName()`, `Cookies.RefreshToken(c)`** — opt in to `__Secure-refresh_token`, which a plain-HTTP origin or sibling cannot set (`__Host-` is impossible there: it forces `Path=/`). Read it back with the method; the package-level `RefreshToken` reads the unprefixed name.
- **`SameOriginGroup(parent, path, cfg, opts...)`** — a group with `RequireSameOrigin` mounted, for `refresh` and `logout`, which have no `RequireAuth`.
- **`Cookies.Partitioned`, `Cookies.HostPrefix`, `Cookies.AccessName()`, `WithAccessCookieName(n)`** — CHIPS attribute and `__Host-access_token` cookie name; pass `cookies.AccessName()` to `WithAccessCookieName` so `RequireAuth` reads it.

### Options

- **`WithUnauthorized(fn)`** — replaces the default `401 {"status":401,"message":"unauthorized"}` so an app can answer in its own error envelope.
- **`WithInternalError(fn)`** — replaces the default 500 `RequireAuth` answers when authentication fails for a non-credential reason (DB/Valkey outage). The failure is logged (`WithLogger`).
- **`WithBearerSession()`** — opt in: a JWT-shaped Bearer token is validated as a session token before the PAT lookup.
- **`WithProblem()`** — opt in: default 401/403/500 (and `AbortError`) bodies become RFC 9457 `application/problem+json` via `ginkit.AbortProblem`.

---

## Usage

```go
cookies := identitygin.Cookies{
    Domain:     cfg.CookieDomain,
    Insecure:   cfg.CookieInsecure, // local HTTP development only
    AccessTTL:  int(cfg.AccessTTL.Seconds()),
    RefreshTTL: int(cfg.RefreshTTL.Seconds()),
}

api := r.Group("/api")
api.POST("/auth/login", func(c *gin.Context) {
    result, err := identityApp.Login(c.Request.Context(), email, password, device)
    // ...
    cookies.Set(c, result.Pair)
})
api.Use(identitygin.RequireAuth(identityApp, identitygin.WithUnauthorized(writeMyEnvelope401)))
api.GET("/me", func(c *gin.Context) {
    claims, _ := identitygin.Claims(c)
    // claims.UserID is the same whether a cookie session or a PAT authenticated the request
})
```

## Credential rules

- A **Bearer header is authoritative**: when present it is the only credential considered. A bad or revoked PAT is a 401 even if a valid session cookie is sent alongside, so a client cannot mask a rejected token behind a session.
- A rejected credential (unknown, revoked, expired token, or an inactive owner) is a 401; the middleware does not distinguish them, so a response never reveals which credential was wrong. Any other error (the store behind identity is down) is a logged 500, never a 401.
- The Bearer scheme is case-insensitive (`bearer x` works, RFC 9110).
- After anything that ends the caller's session as a side effect (logout, password change), call `Cookies.Clear`, or the browser keeps sending a token identity already revoked.
- `Cookies.RefreshPath` defaults to `/api/auth` so the refresh cookie is only sent to the auth endpoints. A cookie only clears if its Path and Domain match the one it replaces, so use the same `Cookies` value for `Set` and `Clear`.

## Trusted proxies

`DeviceInfo` records `c.ClientIP()`. Unless the application configures trusted proxies, gin trusts `X-Forwarded-For` / `X-Real-IP` from any client, so the recorded IP (and anything keyed on it, such as lockouts or rate limits) is spoofable. At startup:

```go
if err := identitygin.TrustProxies(engine, "10.0.0.0/8"); err != nil { // your reverse proxies; none when reached directly
    return err
}
if err := identitygin.CheckTrustedProxies(engine); err != nil { // fails if a spoofed header is still believed
    return err
}
```

`TrustProxies` rejects a malformed entry and any `/0`. `CheckTrustedProxies` sends a probe with a forged header and fails when the engine believes it (gin's default). Neither can know whether the proxies you list are the right ones, and identitygin ships no proxy ranges: Cloudflare and the cloud load balancers publish theirs and change them. A `TrustedPlatform` header (Cloudflare's `CF-Connecting-IP`, say) is trusted from anyone, so use it only when the application is unreachable except through that platform.

## Cookie prefixes

`Cookies.HostPrefix` renames the access cookie `__Host-access_token`, which browsers only accept when it is `Secure`, has no `Domain` and `Path=/`, so it cannot be combined with `Domain`. The refresh cookie can never be `__Host-`: that prefix forces `Path=/`, which defeats the `/api/auth` scoping (the refresh token would ride on every request), so it keeps its name and path. `Partitioned` (CHIPS) needs `Secure`.

## Benchmarks

```bash
go test -run '^$' -bench . -benchmem ./...
```

`bench_test.go` runs the same two use cases (`ValidateAccessToken`, then
`GetUserPermissions` in the permission variant) behind `net/http` and behind gin
with the adapter, with a stub service so only the adapter is measured. On a
13th Gen Intel i7-13620H (2026-11-03, `-count=3`):

| Path | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `RequireAuth` over gin | ~2 200 | 6 195 | 19 |
| the same over `net/http` | ~1 870 | 5 677 | 15 |
| `RequireAuth` + `RequirePermission` over gin | ~2 470 | 6 211 | 20 |
| the same over `net/http` | ~2 100 | 5 677 | 15 |

The adapter costs about 300–400 ns and 4–5 allocations per request at this
level. The end-to-end numbers (real Postgres, Valkey and a password hasher) and
the decision on an `identityhttp` adapter are tracked in identity's backlog.

## Development

```bash
go test -race ./...
golangci-lint run ./...
```

## Related repositories

- [`identity`](https://github.com/ralvarezdev/identity) — companion Go module.
- [`connect-auth`](https://github.com/ralvarezdev/connect-auth) — Connect (RPC) implementation of the microservice.

## License

MIT.
