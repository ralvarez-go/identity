---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, plans/2026-10-29-multi-pool-hardening.md, guides/row-level-security.md, designs/2026-10-29-tenants-above-pools.md, changes/2026-10-29-host-map-and-application-source.md]
---

# L0-15: the deploy gates

## Why

Phase 2 of the multi-pool hardening needed the last gate: a deployment must be able to prove, before it
serves, that the database enforces the pool and that the host map names real applications. Before this,
`rls.Enable()` only `ENABLE`d row-level security (an owner skipped it), could not run twice, and nothing
read the catalog back.

## What changed

- **`migrations/rls`.**
  - `enable.sql` runs `ENABLE` **and** `FORCE ROW LEVEL SECURITY` on every table, and puts
    `DROP POLICY IF EXISTS pool_isolation` before each `CREATE POLICY`. Running it twice, or over a
    database that applied the old ENABLE-only script, converges to the new state without an error.
    `disable.sql` also runs `NO FORCE`, so `Disable` after `Enable` leaves a clean state.
  - The SQL is organized by schema area. `rls.Area{Name, Tables, EnableSQL, DisableSQL, PoolColumns}` and
    `rls.Core`; `rls.Enable(areas...)`, `rls.Disable(areas...)` and `rls.TableNames(areas...)` compose the
    areas they are given, and the core when called with none (so `rls.Enable()` is unchanged for existing
    callers). An opt-in slice ships its own `Area`; none exists yet.
  - Nothing is versioned. The state is the Postgres catalog (`pg_class`, `pg_policies`).
- **`migrations/roles`.** `roles.AuditAppendOnly(app, platform, extraTables...)` renders the same four
  idempotent statements for `audit_events` and for each table an area adds. Role names are unchanged.
- **`tenancy`.**
  - `ApplicationPlatformReader` (optional port), `Service.GetApplicationPlatform`, the query
    `get_application_platform`, and the Postgres and in-memory implementations: a lookup by id with no pool on
    the context, for the platform role. `ErrApplicationDeleted` tells a soft-deleted row from an unknown id
    (`ErrApplicationNotFound`). Over a store without the capability the service returns `ErrNotSupported`.
  - `ApplicationRef{ID, Code, PoolID}` and `Application.Verify(ref)`, the one comparison the CLI (and a
    consumer that builds its host map from the database) shares. It returns every difference joined, each
    wrapping `ErrApplicationMismatch` plus `ErrApplicationIDMismatch`, `ErrApplicationCodeMismatch` or
    `ErrApplicationPoolMismatch`. A declaration missing its id, code or pool is `ErrApplicationRefIncomplete`
    (it would pass by comparing nothing).
  - **Forward compatibility.** `ApplicationRef` is a struct built with field names, so a later field (a
    tenant) is additive. The contract written into its doc: a field added after these three is compared only
    when set. No tenant field exists now.
- **`identity validate`** (the checks live in `internal/deploycheck`, behind small ports, so the command is
  glue and a test substitutes the database):
  - `--multi-pool` reads the catalog through `--dsn`, which must be the **application role**. It reports
    `areas`, `rls-enabled`, `rls-forced`, `rls-policy`, `role-owner`, `role-bypassrls`, `role-privilege` and
    `wiring`. It fails closed: an unreadable catalog, a missing table, a missing or different
    `pool_isolation`, or any extra policy is a failure.
  - `--mapping <file>` with `--platform-dsn` (or `IDENTITY_PLATFORM_DSN`).
  - `identitygin` is untouched and still reads no database.

## The mapping file

JSON, one entry per host, with the names of `identitygin.HostApplication`:

```json
{
  "hosts": [
    {"host": "shop.example.com",  "app_id": "<application id>", "code": "shop",  "pool_id": "<pool id>"},
    {"host": "admin.example.com", "app_id": "<application id>", "code": "admin", "pool_id": "<pool id>"}
  ]
}
```

Strict: an unknown field, content after the document, a blank host, a host with a scheme, path, port or
wildcard, or a repeated host is an error. Hosts are lower-cased and lose a trailing dot, as the host map does.
For each host the command reads the `applications` row by id with the platform role and checks that it exists,
is live, and has the declared id, code and pool. Every failing host is reported in one run, each naming its
host (`errors.Join`). An empty mapping fails. A mapping read through the application role fails with "not
found", which is the point: only the platform role may ask which pool an application serves.

## Corrections to the design

- **S9 said `validate` checks that the issuer is strict and the `auth` store requires the pool.** The stock
  `identity` command composes no service (its own doc says so), so it cannot see that. `identity.New` already
  refuses a non-strict graph when `Config.MultiPool` is on (`ErrMultiPoolConfig`). The port
  `deploycheck.WiringInspector` and the checks exist and are tested with fakes; the stock command passes
  `UnknownWiring`, and reports `wiring: skipped` with that reason. A deployment that wants the check in its own
  command needs a public way to embed it, which is a decision for the owner (see the report).
- **"A single-pool instance is not flagged"** is decided by the wiring (`MultiPool` off), for the same reason.
  Against the stock command the database checks always run: pass `--multi-pool` only for a multi-pool instance.
- **`task test:integration` runs `-run Integration`**, so it does not run the Postgres adapter tests. The real
  gate for this change is `go test -p 1 ./...`.

## What FORCE changes for a deployment

`FORCE` binds the table owner. Proved by `TestForce_bindsTheTableOwner`: an owner with no `BYPASSRLS` reads
every row under ENABLE and none (or its pool's) under FORCE. DDL is unaffected; a **data** migration, a
backfill or a dump run as a plain owner now matches zero rows. The fix is in the deployment, not the SQL: run
those as the platform role, or wrap them in `rls.Disable()`/`rls.Enable()`. Documented in the
[guide](../guides/row-level-security.md). The role model is unchanged. Likewise `DROP POLICY IF EXISTS
pool_isolation` replaces a hand-written policy of that name; `validate` reports a policy of that name that
differs from the expected one, and any other policy on a protected table.

## Verified

| Claim | Command |
|---|---|
| FORCE, repeatable, converges from ENABLE-only, `Disable` leaves a clean state, a fake area composes | `go test -p 1 ./migrations/rls/` |
| `AuditAppendOnly` takes extra tables and stays idempotent | `go test ./migrations/roles/`, `go test -p 1 ./auth/postgres/ -run Audit` |
| Platform lookup across pools, deleted, unknown, no capability; `Verify` | `go test ./tenancy/ ./tenancy/memory/`, `go test -p 1 ./tenancy/postgres/` |
| The gate against the real catalog (owner, BYPASSRLS, ENABLE-only, custom and extra policies) | `go test -p 1 ./internal/deploycheck/` |
| The command end to end (application role, superuser, mapping with the platform role) | `go test -p 1 ./internal/cli/` |
| Whole module | `task check`; `go test -p 1 ./...` |

Matrix status by adapter and RLS mode is unchanged by this piece (it adds no matrix row): the matrix still runs in
memory and on Postgres, with the setting on and off.
