---
adr: 14
status: accepted
date: 2026-12-15
project: identity
---

# MCP-facing OAuth 2.1 authorization server lives in the oauth slice

## Context

ralvapass grew a public OAuth 2.1 authorization server for remote MCP clients
(`ralvagym`, `ralvafi`, `ralvadocket`) as `identity/oauth21`: RFC 8414 metadata,
PKCE `S256`, pre-registered clients, Client ID Metadata Documents (CIMD),
RFC 8707 resource binding, RFC 9207 `iss`, and rotating refresh tokens with
family revocation. Only ralvapass consumes it today, but the protocol is
generic and every deployment that fronts an MCP server needs the same surface.

The framework rule (docs/plans/2026-11-13-identity-surfaces-onto-lib.md) keeps
the domain, stores, tokens and migrations in `go.ralva.dev/identity/v3`; the
deployment owns its wire layer, HTML login/consent pages, its application
registry, its user authentication and its signing keys. Backlog items
`jfgw9e` (MCP OAuth 2.1 provider) and `45yqdq` (OIDC provider via fosite or
zitadel) are related but distinct: this server issues OAuth access tokens for
resources and is not an OIDC provider.

## Options considered

- **Leave it in ralvapass** — no library surface change, but every other
  deployment reimplements the protocol, and the token signer keeps parsing
  keys outside `auth/jwt`, bypassing ADR 0012's algorithm allow-list.
- **Adopt fosite or zitadel/oidc** — full OIDC implementation, but larger
  dependency and different scope than MCP-facing OAuth 2.1 with DCR disabled;
  the shipped protocol surface is small and already tested.
- **Move a generic `oauth` slice into `identity/v3`** — the protocol, models,
  ports, memory and Postgres stores, CIMD resolver adapter and migration move
  into the framework; ralvapass keeps its world: HTTP handlers, HTML UI,
  application lookup, user authentication adapter, config and CLI.

## Decision

Create the `oauth` slice in `go.ralva.dev/identity/v3`:

- Package `oauth` owns the models, errors, PKCE helpers, protocol service and
  ports (`Store`, `ApplicationLookup`, `UserAuthenticator`, `AccessTokenSigner`,
  `ClientResolver`).
- Clients are pre-registered rows or HTTPS CIMD metadata documents resolved by
  the `oauth/cimd` adapter (SSRF-hardened). No dynamic client registration:
  `registration_endpoint` stays omitted.
- PKCE `S256` is mandatory. Authorization codes are single-use, hashed, and
  expire in 5 minutes. Refresh tokens are opaque, hashed, rotate on use, and
  reuse revokes the family. Access tokens are resource-bound (RFC 8707) with
  RFC 9207 `iss` on authorization responses; the default refresh lifetime is
  30 days. Access-token minting is behind `AccessTokenSigner`; the deployment
  signs through `auth/jwt.Signer.SignClaims` so the active key algorithm
  (EdDSA or ML-DSA) is used without bypassing the allow-list.
- `oauth/memory` and `oauth/postgres` implement `Store`; the slice ships its
  schema in `oauth/migrations` (goose, own version table
  `identity_oauth_schema_version` via `migrate.Slice{Name: "oauth"}`). Its
  tables use `IF NOT EXISTS` so deployments that created them earlier in a
  service migration can adopt the slice without a rewrite.
- The slice keeps the existing token claim shape: no `client_id` claim, so
  resource servers that verify with identity's unscoped `ValidateAccessToken`
  accept the token while `aud` carries the application code and resource URI.
- HTTP endpoints, the HTML login/2FA/consent pages, CSRF and sealed pending
  state, config and the CLI stay in ralvapass; they are deployment surfaces.

## Consequences

- Other deployments can mount the same protocol with their own adapters and
  UI without copying ~1,500 lines of OAuth logic.
- Postgres and memory stores share one conformance suite; schema moves move
  under `identity_oauth_schema_version` for new installations.
- `auth/jwt.Signer.SignClaims` is a new exported primitive; OAuth tokens are
  covered by the same algorithm agility and preflight checks as access tokens.
- ralvapass's `ralvapass oauth` CLI and public listener keep their contract;
  `OAuth 2.1` stays an optional feature wired only when `IDENTITY_OAUTH_ADDR`
  is set. Revisit only if a consumer needs OIDC (ID token, userinfo) or
  dynamic client registration.
