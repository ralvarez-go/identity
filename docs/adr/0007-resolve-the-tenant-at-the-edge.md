---
adr: 7
status: accepted
date: 2026-10-29
project: global
---

# Resolve the tenant at the edge, never from the token

## Context

Tenant isolation now lives in three places: the `user`, `pat`, `serviceaccount` and `tenancy` stores
filter every read and write by the pool on the context; `auth` scopes in the use case and through the
policies; and every one of the eighteen tenant tables carries `pool_id`, pinned to its parent by a
composite foreign key, so `migrations/rls` is a set of equalities with no subquery
([changes/2026-10-29-every-tenant-row-carries-its-pool.md](../changes/2026-10-29-every-tenant-row-carries-its-pool.md)).

What is missing is not isolation but **routing**: something has to put the pool on the context before
the first store call. Every auth flow resolves the user through the pool-scoped lookup — password
login by email, refresh by hash then user, magic link, one-time token, usernameless passkey by the user
handle, a personal access token by its hash — so a missing pool is a silent fall back to the default
pool (`scope.Pool`) or, with the policies on, a "not found" that reads like a bug. `identitygin` sets
neither the pool nor the application today; the consumer does, if it remembers.

Three facts shape the decision:

1. **The first lookup cannot learn the pool from itself.** A refresh token or a PAT names its user, and
   the user names the pool, but the read that would return the user is already pool-filtered. Something
   upstream must know the tenant.
2. **The application is the right anchor.** `applications` has an `id` (UUIDv7), a `code` and a
   `pool_id`; `roles`, `service_accounts` and `app_memberships` already pin `(app_id, pool_id)` to it.
   The `code` is the JWT audience, and it is unique only among **live** rows, so a soft-deleted
   application's code can be reused by another application in another pool; the `id` never is reused.
3. **The token is not a tenant document.** An access token is signed and short-lived, but a refresh
   token, a PAT and a one-time token are opaque and hashed, and none of them can carry a claim. A pool
   claim would also add a second source of truth for a fact the row already holds, and it invites a
   handler to trust the tenant the bearer names.

## Decision

1. **The deployment declares `host → application`**, and the application's own row is the only source
   for both the code (audience) and the pool. The edge sets `scope.WithPool(ctx, app.PoolID)` and
   `scope.WithApplication(ctx, app.ID, app.Code)` before any identity call. A host the deployment does
   not declare is refused; it never falls back to the default pool.
2. **The mapping is static configuration, validated when the process starts**, and fails to build on a
   missing field, a duplicate host or an incomplete entry. A DB-backed cache with the platform role is
   the documented option if hosts must change without a deploy, with invalidation on
   `RepointApplication` and `DeleteApplication`. A `SECURITY DEFINER` lookup is reserved for a host
   that serves several pools in one hostname and cannot use a subdomain or a path.
3. **The pool is not a token claim.** From v3 an access token also carries the application id in `azp`;
   `aud` stays the application code and is checked against the application resolved for the request, so
   a token of one application is not accepted by another of the same pool.
4. **Keys are per purpose, not per pool.** One JWT signing keyring (rotated by `kid`), one ceremony key
   ring, one `SecretBox` keyring and one backup-code pepper keyring. A contract that asks for
   tenant-specific material at rest is served by deriving a per-pool key from the master (HKDF) under
   the existing version prefix, not by managing N independent secrets. Signing keys stay per
   deployment: the tenant check is the row's pool, not the signature.

## Consequences

- A multi-pool deployment configures the map; a single-pool one declares nothing and keeps the default
  pool. `WithRequiredPool()` on the stores turns a forgotten context into `scope.ErrNoPool` instead of a
  read in the default pool, and is what a multi-pool deployment should switch on.
- One application per host for now; a host that serves several pools needs a subdomain, a path prefix,
  or an exception recorded here.
- The audience check per request is required: `(*jwt.Verifier).ValidateAccessFor` exists, but
  `identity.Service` exposes only the deployment-wide audience today, so an additive
  `ValidateAccessTokenFor` has to cross the issuer port and `identitygin` calls it when the context
  carries an application code.
- The resolver lives in `identitygin` so it is written and tested once; a consumer that already
  resolves its tenant keeps its middleware and only sets the same scope.
- The mapping is deployment data: changing it is a deploy (or a cache refresh), and the app → pool edge
  stays the database's, not the configuration's.

## Alternatives considered

- **The pool as a claim in the token** (access JWT claim, `pat_<pool>_…` prefix): redundant with the
  row, impossible for the opaque tokens without a format migration, and it leaks the tenant into logs
  and mail links. It also makes the token, not the host, decide the tenant.
- **`SECURITY DEFINER` first**: a privileged function on the hot path to answer a question the
  deployment already knows, with an owner-run object to audit.
- **A DB cache by default**: a second, more privileged DSN in every process and a staleness window on
  repoint, for data that changes at deploy time.
- **One signing key per pool**: N keys to rotate and a verifier that must know the pool before it can
  choose one, for no isolation the pool check does not already give.
