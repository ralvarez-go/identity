---
title: Validate OAuth 2.1 client_id-less access tokens natively in auth/jwt
priority: p2
section: identity
topics:
    - oauth
    - jwt
related:
    - ralvafi#mdg5r9
    - ralvafi#vazz55
---
OAuth 2.1 access tokens minted by `ralvapass` intentionally omit `client_id`, carry a non-empty
`scope`, and bind the application through `aud: [appCode, resource]`.

Currently `ralvafi/internal/identity/mirror/mirror.go` decodes the unverified JWT payload
(`hasOAuthScope`) solely to decide whether to retry validation unscoped, and `jwtDots = 2` is
duplicated across `identity/gin/auth.go`, `ralvafi/internal/caller/authn/authn.go`, and `mirror.go`.

Work:
1. Support validating `client_id`-less OAuth 2.1 access tokens (requiring matching `aud` and
   non-empty `scope`, while still rejecting legacy `client_id`-less session tokens with no `scope`)
   directly in `auth/jwt` (or `identity` verifier helpers).
2. Consider exposing a small shared compact-JWT shape helper so consumers stop repeating `jwtDots`.
3. Once published, consumer apps delete their unverified-payload retry workaround.

## Progress (2026-12-18)

Implemented (uncommitted, not tagged/published):
- `auth/jwt/issuer.go`: added `Scope string json:"scope,omitempty"` to `jwtClaims`.
- `auth/jwt/claims.go`: added `IsCompactJWT(raw)` and `checkClientIDOrOAuthScope(jc, appID)`
  (accepts `client_id`-less tokens only when `aud` matches and `scope` is non-empty; legacy
  `client_id`-less tokens without `scope` stay refused).
- `auth/jwt/verifier.go` and `auth/jwt/keyed.go`: `ValidateAccess` uses
  `checkClientIDOrOAuthScope`; `ValidateAccessForApplication` stays strict (`checkClientID`).
- `auth/jwt/oauth_access_test.go` covers valid OAuth JWT, strict `ValidateAccessForApplication`,
  missing `scope`, wrong `aud`, wrong `client_id` with `scope`, and `IsCompactJWT`.
- Remaining: commit/tag/publish `identity/v3`, then delete `hasOAuthScope` in `ralvafi`
  (`ralvafi#3avr09`).
