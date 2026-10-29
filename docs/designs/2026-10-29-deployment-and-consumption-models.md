---
status: draft
project: identity
date: 2026-10-29
related: [adr/0007-resolve-the-tenant-at-the-edge.md, designs/2026-10-29-tenant-resolution.md, designs/2026-10-28-tenant-isolation-threat-model.md, guides/row-level-security.md]
---

# How identity can be deployed and consumed

## Scope

`identity` can be run inside each application, or behind a central service that applications call. It can serve one
pool or several, in one instance or in several. This design states the options, what each one guarantees, and which
one to choose. It is about deployment and consumption, not about the API: the API is the same in every model.

## Who is who (the words)

The vocabulary is overloaded, so this document uses three precise terms:

| Term | What it is | Where it lives |
|---|---|---|
| **Application** | A client: a web app, a mobile app, an MCP server, a service. It has an id, a code (the token audience) and a pool. Token authentication is an application, or a user of it | `applications` |
| **Pool** | The **identity directory and data boundary**: a set of users, their credentials, sessions and the applications that sign them in. Email is unique inside a pool (`users_pool_email_active_key`, migration 021), not globally | `user_pools` |
| **Instance** | One running deployment: one process (or set), one DSN, one set of signing keys, one operator. Called **trust domain** below | deployment |
| **Host map (edge)** | The host → application route a deployment serves. `identitygin.Tenant` and `identitygin.Tenants` are the historical names for this map; they are not a business tenant | deployment config |
| **Organization** | A business tenant inside a pool: one identity can belong to several organizations. Not modeled yet; it is the future `org/` slice | — |
| **Auth config** | Password policy, MFA, SSO and the other `auth.Config` values. One per instance, not per pool | instance config |
| "Tenant" | A business word, not a technical one. It maps to an organization (business tenancy inside a pool) or to a trust domain (isolation). This document avoids it | — |

The one sentence that orders everything: **the pool is a data boundary; the instance is the trust boundary.**

A pool is not a business tenant. A business tenant can be modeled in two ways:

- **as an organization inside a shared pool** — one identity per person, belonging to several organizations, with the `org/` slice providing memberships, roles and isolation at the business layer (not built yet);
- **as a pool per business tenant** — separate identity directories, so the same email registers again in each pool and users of one pool do not exist in the other (the model the data layer supports today).

A third case is a business tenant that spans several pools (employees and end customers, for example): it is several pools/applications, and the business layer maps the tenant to them; the library does not need to know.

The practical limit is **auth config**: `auth.Config` is per instance, and a pool only carries `session_scope`, `pat_scope_max` and `allow_shared` (ADR 0008). If two business tenants need different MFA, SSO or password policy inside one instance, the library does not provide it per pool today: the answer is a separate instance (N × 1 or N × 2) or a future per-pool/per-organization auth policy. Pools in one instance are isolated by code and RLS **against bugs**, not cryptographically or against the operator.

## Two ways to consume identity

| | **C1. In process** (library) | **C2. Remote** (client of a central service) |
|---|---|---|
| Who runs identity | each application's process | one identity service |
| Who holds the signing key and the DSN | the application's process | the service |
| Who can mint a token | the process (and its operator) | the service (and its operator) |
| The client's credential | none toward identity: it *is* identity | its service account (`serviceaccount`: client id + secret → token) |
| Blast radius of a compromised client | everything that process can reach (its pools, its database role) | its own application and pool |
| Latency | none (a function call) | one more network hop |
| What it needs from identity | the module + a DSN | an HTTP API + `identityclient` |

Today finance, ralvagym, repuestos and the `-bus` modules are **C1**. `identity-service` is **C2** for the
applications that call it. Both are supported by the same code; what changes is who holds the key.

In **C1** there is no boundary between the pools an instance serves: the process holds one signing key and one
database role and chooses the pool it puts on the context. In **C2** a client cannot exceed its application: every
request must derive the application (and its pool) from the **authenticated service account**, never from a
parameter, and the service must refuse a `pool_id`, `app_id` or `user_id` that names another tenant (the stores
already answer "not found" for an id of another pool). The central service's platform operations (create or move a
pool, cross-pool reports, pruning) take a separate, platform credential that a client never has.

## Two deployment axes

What people call "models" are two independent choices:

| | **One instance** (one DSN, one key set) | **One instance per trust domain** |
|---|---|---|
| **One pool per instance** | **Model 1** — one service, one pool | **N × model 1** — each trust domain its own deployment |
| **Several pools per instance** | **Model 2** — multi-pool in one service | **N × model 2** — each trust domain its own deployment, with its pools inside |

There is no third model. What was called "model 3" is the right-hand column: several instances, each of which is a
model 1 or a model 2 inside. Its properties come from the **deployment**, not from how many pools it holds:

- keys and database per instance, so a token minted in one instance does not verify in another;
- a compromise affects one instance;
- what crosses instances is lost (SSO, linked accounts, global administration and reports), while **inside** an
  instance it keeps working across its pools.

## The rule

**The instance is the trust boundary; the pool is a data boundary.**

- Inside an instance all pools share the process, the signing key, the database role and the operator. They are
  isolated by code (`scope.WithPool` in the stores) and, when enabled, by row-level security — that is, against
  bugs, not against the operator. `WithRequiredPool()` turns a forgotten pool into `scope.ErrNoPool`.
- Between instances there is cryptographic and physical separation: nothing is shared but the code.

Two consequences decide a product, not a library:

- two pools of the **same customer** (same contract, same guarantees, same operator) can live in one instance —
  model 2 — and the isolation work is what makes that safe against bugs;
- two pools of **customers who do not trust each other** need **different instances**, even if each instance is a
  model 1 with a single pool. Calling them "tenants" changes nothing;
- a customer with inner divisions that also do not trust each other (brands, subsidiaries with their own
  requirements) needs an instance **per division**, not per customer.

## When each one fits

| Model | Isolation between pools | Blast radius of an operator or a compromise | Cross-pool features | Cost |
|---|---|---|---|---|
| **1** | n/a (one pool) | that pool | n/a | one deployment |
| **2** | code + RLS (against bugs) | **every pool in the instance** | yes, inside the instance | one deployment |
| **N × 1** | cryptographic + physical | one pool | none between instances | N deployments, N databases, N rotations |
| **N × 2** | cryptographic + physical between instances; code + RLS inside | one trust domain | inside each domain | N deployments, each with the cost of a model 2 |

Practical notes:

- **N × 1 is the simplest and strongest**: one pool, so the tenant resolver needs a single entry (or none), the
  default pool is the right one, and the signing key is that pool's. It is the right shape for a customer who
  requires physical separation.
- **Model 2 is the multi-tenant mode this repository supports**: the resolver in `identitygin` (host → application),
  the pool filters in the stores, row-level security and the platform role
  ([ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md)).
- **Per-pool signing keys only make sense when the signer is per pool**, that is, in N × 1 (or N × 2 with one pool
  each). In a single instance serving several pools, the signer holds every key: per-pool keys add rotation work and
  protect nothing.
- **Every application inside a pool must verify the audience it serves** (`aud`, and `client_id` with the application id
  from v3). Without it, a token of application X is accepted by application Y of the same pool.

## Moving between models

| From → to | What it takes |
|---|---|
| 1 → 2 | new pools, the tenant resolver, `WithRequiredPool()`, row-level security enabled, an application per host; no data moves |
| 2 → N × 1 | a new instance per pool: a new database, the pool's rows moved (no tooling: export and import), a new key set, and DNS for the host. Users must sign in again in the new instance |
| 2 → N × 2 | split at the trust domain: the same, moving a whole set of pools at once |
| N × 1 → 2 | merge instances into one: users of both pools in one database, one key set, and the tokens of the retired instance stop verifying (users sign in again) |

The splits are not a configuration flag: they move data and invalidate sessions. Plan them with the release notes
and the consumers.

## What identity supports today

- **C1 and C2**: the same library; in C2 the client is the service account of `serviceaccount`.
- **Model 1 and 2**: the pool on the context, the pool filters in the `user`, `pat`, `serviceaccount` and `tenancy`
  stores, `auth` scoped in the use case, row-level security opt-in, the platform role and its guide.
- **Host → application resolution**: `identitygin.Tenant`/`Tenants`/`Middleware` (the historical names for the
  host map; [design](2026-10-29-tenant-resolution.md)).
- **Not yet**: the audience check per request (`ValidateAccessTokenFor`) and `client_id` (v3); a `self` endpoint for a
  client to read its own application; a boot-time `ApplicationSource` (S2/S3; L0-14 ships the port and the S1 static
  source, with no database read in `identitygin`); and the C2 authentication flow itself (a service token for a
  service account, plus the pool bootstrap above).

## What a C2 service must guarantee (checklist)

1. The application and the pool of a request come from the **authenticated client**, never from `pool_id`,
   `app_id` or `host` supplied by the caller.
2. Any id the caller passes is checked against its own pool; the stores answer "not found", and the API does not
   distinguish it from a missing row.
3. Platform operations (pools, cross-pool reports, pruning, migrations) use a credential a client never holds.
4. Every resource server verifies the token's audience against the application it serves.
5. A client cannot enumerate applications or pools.

## The service-account bootstrap (C2)

A client of a central service proves itself with its service account (client id and secret). Today:

- `serviceaccount.Service.Authenticate` validates the pair (constant-time digest, a comparison burned for an
  unknown id), but **nothing in `identity` exposes it**: no request validates a service account, and no token is
  issued for one. It is a slice with a store and a use case, not a wired flow.
- The store's `GetByClientID` filters by the pool on the context (migration 036), so `Authenticate` only works in
  the default pool. In a multi-pool instance the pool is exactly what the client does not carry, so the lookup is a
  **bootstrap**, of the same kind as the tenant map: `client id → (app, pool)` through the platform role or a
  narrow `SECURITY DEFINER` (`client_app(client_id) → (app_id, pool_id)`), and only then `Authenticate` inside that
  pool.

The end state: the client presents id and secret **once**, receives a short-lived service token (the account id as
its subject, the application id in `client_id`, the service as `aud`), and every request validates that token like any
other bearer — signature, active row, audience — not the raw secret. Revocation is the account's row; last use is
recorded best-effort.

## Open questions

- Which model does each product pick? The library supports all four; the decision is contractual and operational.
- Should identity-service serve several trust domains, or one instance per customer? If the latter, the C2
  checklist applies per instance and the shared-TCB caveat disappears.
- When a pool moves to its own instance, is a data migration tool worth building, or is exporting the pool
  acceptable?
