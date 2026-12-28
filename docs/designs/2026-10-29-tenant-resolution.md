---
status: draft
project: identity
date: 2026-10-29
related: [adr/0007-resolve-the-tenant-at-the-edge.md, designs/2026-10-29-secret-lookups-and-the-pool.md, designs/2026-10-28-tenant-isolation-threat-model.md, guides/row-level-security.md, guides/upgrading-consumers.md]
---

# Host → application resolution at the edge: where the map comes from

> The file name keeps the historical “tenant” word. The `identitygin` API is
> `HostApplication`/`HostMap`; the file name is historical. In this document “tenant” is a business
> word, not the pool: the map is **host → application**, and the pool is the
> identity directory and data boundary. See the vocabulary in
> [deployment and consumption models](2026-10-29-deployment-and-consumption-models.md).

## Scope

[ADR 0007](../adr/0007-resolve-the-tenant-at-the-edge.md) decides *that* the host → application route (the ADR's
“tenant”) is resolved at the edge from a host → application map and *that* the pool is never a token claim. This design is the implementation: which fields
come from configuration, which from the database, how the map is built and validated, what that does and does not
guarantee, and how it evolves when an application can authenticate for its own row. It does not re-open the ADR.

## Where this runs

<!-- diagram: docs/diagrams/host-resolution.mmd -->
```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant E as Edge (identitygin)
    participant H as host map (application_hosts, or the file)
    participant S as identity.Service

    B->>E: request app.example.com
    E->>H: resolve the host
    Note over H: host_lookup lets every role read the row
    H-->>E: app id and pool id
    E->>S: scope the request to that pool and application
    S->>S: sign-in or refresh inside that scope
```
<!-- /diagram -->

`identity` is a library: it has no process, and nothing here runs "in identity". The edge is **each consumer
process** that mounts `identitygin` (the consumer apps, identity service — which is one more consumer). `identitygin`
ships the code; the consumer supplies the configuration and, when it does, the credential that reads the row. Which
shapes a deployment can take, and what each one guarantees, is in
[how identity can be deployed and consumed](2026-10-29-deployment-and-consumption-models.md).

```
request ──▶ consumer process
              ├─ the host-map middleware (`HostMap.Middleware`): host → application → scope.WithPool + scope.WithApplication
              ├─ RequireAuth: token checked in that pool (and, when it lands, against that app's code)
              └─ use case: login / refresh / magic link / passkey / PAT, all pool-scoped
```

## The data and its source of truth

`applications` holds `id` (UUIDv7), `code` and `pool_id`, and `(id, pool_id)` is unique since migration 034, so
`roles`, `service_accounts` and `app_memberships` are pinned to the same pair. That row is the source of truth for
three of the four fields:

| Field | Nature | Today | Target |
|---|---|---|---|
| `host` | Deployment data (DNS, proxy, cert) | configuration | configuration |
| `app id` | The deployment's choice of which application this host serves | configuration | configuration |
| `code` | The application's, the token audience | configuration (copy) | **the row** |
| `pool` | The application's pool | configuration (copy) | **the row** |

The copy is the weak point: nothing at runtime can tell that a configured `(code, pool)` belongs to the configured
app id, because reading `applications` needs the pool first. That is why the target is to stop copying the two
fields the row already knows. S1, the default shipped first, keeps the copy and validates it at deploy with
`--mapping`; S2/S3 remove it by reading the row at boot.

## Implemented today

`identitygin.HostApplication{Host, AppID, Code, Pool}`, `NewHostMap` and `HostMap.Middleware` (2026-10-29):

- `NewHostMap` refuses an empty map, an entry missing any of the four fields, a duplicate host once normalized, and
  a host with a scheme, path, wildcard or non-default port. Hosts are lower-cased and stripped of a trailing dot and
  of `:80`/`:443`.
- `Middleware` sets `scope.WithApplication(ctx, AppID, Code)` and `scope.WithPool(ctx, Pool)` on the request before
  the routes, and answers **404** for a host the map does not declare. The zero value serves nothing: fail closed,
  never the default pool.
- All four fields come from configuration. There is no startup check against the database, so a typo in `code` or
  `pool` is not caught by the library.

## Target: configuration declares only the deployment's own edge

Keep `host → app id` in configuration and read `code` and `pool` from the row, so the application → pool edge can
never be mistyped, and a `RepointApplication` only needs a restart (or a cache expiry) instead of a hand edit.
S1 (static, validated at deploy) still copies `code` and `pool`; it validates them against the row with
`cmd/identity validate --mapping`. S2/S3 remove the copy by reading the row at boot.

Behind a port, so `identitygin` does not care where the map comes from and a consumer picks its trust model:

```go
// ApplicationIdentity is the part of an application row the host map needs.
type ApplicationIdentity struct {
	ID   string
	Code string
	Pool string
}

// ApplicationSource resolves the application a host serves. The consumer
// supplies the implementation; identitygin ships the static one and documents
// the other two.
type ApplicationSource interface {
	// Lookup returns the application for appID, or an error when the application
	// does not exist, is not live, or cannot be read.
	Lookup(ctx context.Context, appID string) (ApplicationIdentity, error)
}
```

Three implementations, in order of privilege:

| Source | What it needs | Privilege | When it fits |
|---|---|---|---|
| **S1. Static, validated at deploy** | the four fields in config; `cmd/identity validate --mapping` with the platform role | none at runtime | the default; the smallest change |
| **S2. Platform read at boot** | a second DSN with the platform role, opened once | a privileged credential in the process | hosts change without redeploy, but the operator accepts the DSN |
| **S3. Authenticated self-lookup** | the application's own service-account secret | an application credential | the deployment wants least privilege, or applications provision themselves |

### S3 in detail: the application authenticates for its own row

`service_accounts` already gives an application a client id and a secret, and `app_id → applications.pool_id` is one
row. So at boot the process can:

1. authenticate with its service account (client credentials) and get a short-lived token;
2. ask for its own application (`self`): `{id, code, pool}`;
3. assert the returned `id` equals the configured app id — a swapped credential or a wrong app id fails the boot;
4. cache the answer for the life of the process (or a TTL), and start.

This removes the platform DSN from every process: the credential a deployment holds can only read its own
application and pool.
It does **not** remove the host → app id edge, and it adds a boot dependency on the identity endpoint, which the
process handles by retrying and failing closed.

What it must not become: an **unauthenticated** `host → app` lookup. That would be an open enumeration of the
deployment's applications and pools and would let a caller choose its pool by naming a host.

### Boot protocol (any source)

```
read config: host → app id  (+ the source's credential, from the secret store)
resolve:     app id → code, pool        (S1: from config; S2/S3: from the row)
assert:      resolved.id == configured app id, code and pool non-empty
cache:       for the process (S2/S3) or read per request (S1)
start:       on failure, refuse to start (fail closed), with a retry for S2/S3
```

The resolved map is logged once at startup, without secrets, so an operator can see which host serves which
application and pool — the check a reviewer actually performs.

## What this verifies, and what it does not

| Control | Catches | Does not catch |
|---|---|---|
| `NewHostMap` shape validation | an incomplete entry, a duplicate host, a malformed host | a wrong but well-formed app id |
| Boot resolution against the row (S2/S3) | a deleted or unknown application, a stale `code`/`pool` copy | a `host → app id` swap between two live applications |
| Deploy-time validation (S1) | the same, at deploy time, without a runtime privilege | the same swap |
| 404 on an undeclared host | an unmapped host reaching the default pool | a misrouted but declared host |
| Audience check per request + `client_id` (pending) | a token of another application, a recycled code | a token minted for the app the host wrongly declares |

**The residual risk is the `host → app id` edge itself.** It is deployment data, of the same kind as DNS and the
TLS certificate; if it points at another live application, every layer above is internally consistent and wrong.
No library can check it against the truth, because the truth is also configuration. It is mitigated by the startup
log, a review of the map at deploy time, and — the real control — the edge: one host routed to one deployment, one
certificate per host.

## Audience binding (the other half)

A token is valid in its pool because the store looks it up with that pool; but two applications in **the same pool**
on different hosts still share one audience list. To close that:

- add `identity.Service.ValidateAccessTokenFor(ctx, raw, audience)` over the issuer port (the `jwt` verifier already
  has `ValidateAccessFor`), and have `identitygin.RequireAuth` use it when the context carries an application code;
- at v3, put the **application id** in `client_id` so the binding does not depend on a string that a soft delete can
  recycle (`applications_code_active_idx` is unique only among live rows).

## Lifecycle

| Event | What the deployment does |
|---|---|
| A new host or application | add the entry and deploy; the boot log confirms the pair |
| `RepointApplication` (app moves pool) | S1: update config and deploy; S2/S3: restart (or wait for the TTL) |
| `DeleteApplication` | remove the entry; an undeclared host is already 404 |
| A pool is created | nothing here: a pool is chosen by the application, not by the host |
| Boot cannot resolve (S2/S3) | retry, then refuse to start; never serve with an empty or partial map |

## Tests

- `identitygin`: shape validation, normalization, 404 on an unknown host, scope set before the handler (done);
  plus an `ApplicationSource` fake for the boot path (to add).
- Cross-pool end to end with `identitytest`: two pools, two host → application entries, a login, a refresh and a PAT from B
  succeed on B's host; the same refresh on A's host is `ErrTokenInvalid` and leaves B's session intact.
- Same-pool, two applications: a token of app X presented on Y's host is rejected by the audience check (to add).
- Boot: a source that returns a different app id than the configured one refuses to start (to add).

## Phases

1. **Now (shipped):** `HostApplication`/`HostMap`/`Middleware` with the four fields in configuration; 404 fail-closed.
2. **Next:** the `ApplicationSource` port, the S1 static source, the host-map builder and the deploy-time check
   (`cmd/identity validate --mapping`, platform role); the audience check per request. S2/S3 stay optional.
3. **Then:** S3 (service-account self-lookup) as the low-privilege alternative to S2, with the two-pool end-to-end
   test; wire the consumers and delete their ad-hoc host-map code.
4. **v3:** `client_id` with the application id; the release notes state the new claim.

## Open questions

- Does any consumer serve several pools under one hostname? If so, the map needs a path or a subdomain, or the
  `SECURITY DEFINER` exception the ADR reserves.
- Is the deploy-time check enough for S1, or does the operator want the row read at boot (S2/S3) as the default?
- Should a central resolver live in identity service for the pools and applications it manages, or does each deployment resolve
  its own? This design assumes the latter; a central one would be one more consumer of the same pieces. The
  deployment shapes are compared in [deployment and consumption models](2026-10-29-deployment-and-consumption-models.md).
- TTL for a cached row (S2/S3): a repoint is rare, so a restart-first policy with a generous TTL is likely enough.
