---
status: done
project: identity
date: 2026-10-29
related: [changes/2026-10-29-deploy-gates.md, changes/2026-10-29-host-map-and-application-source.md, designs/2026-10-29-tenant-resolution.md, guides/row-level-security.md, adr/0007-resolve-the-tenant-at-the-edge.md]
---

# The host → application map in the database

## Why

The host map lived in a file or code each deployment kept, and `validate --mapping` existed to catch it drifting from the
`applications` rows. Putting the host in the database leaves one source and one less local file (owner, 2026-10-29).

## What changed

- **Migration 042** adds `application_hosts(host PK, app_id, pool_id, created_at)`. The host is unique across every pool, because the edge
  resolves it before it knows the pool. A composite foreign key `(app_id, pool_id)` to `applications` pins the copied pool. A `CHECK` keeps the
  stored form the normalized one (lower case, a bare name: no scheme, path, port, wildcard or trailing dot).
- **`tenancy`.** `ApplicationHost`, `ErrHostNotFound`, `ErrHostTaken`, `ErrInvalidHost`, `NormalizeHost`, and the optional ports `HostWriter`,
  `HostReader` and `HostStore`. `Service.AddHost`, `RemoveHost`, `ListApplicationHosts`, `ResolveHost` and `ListHosts`. Postgres and memory
  adapters, with a `storetest` case both run.
  - `ResolveHost(ctx, host)` needs **no pool on the context**: it reads the host row, then the application inside the pool that row names, so
    a row-level-security role finds it. A host whose application is gone is `ErrHostNotFound`.
  - `AddHost` takes the pool from the context and only a live application of that pool can be named. Deleting an application frees its hosts.
  - `ListHosts` is the platform's cross-pool page, for loading the host map at start-up.
- **Row-level security (option 2).** `application_hosts` has `pool_isolation` (writes stay pool-scoped) **and** `host_lookup FOR SELECT USING
  (true)`. Every role reads every host row, so every pool's `app_id` and `pool_id` are readable by the application role: that is the accepted
  exposure. `rls.Area.ExtraPolicies` declares `host_lookup`, and `validate --multi-pool` accepts exactly that policy (same name, command,
  predicate) and still reports any other. A database set up with the old script now fails `rls-enabled`/`rls-forced`/`rls-policy` for this table
  until `rls.Enable()` is applied again, which is the intended signal.
- `validate --mapping` is unchanged and still works for a deployment that keeps a file; its host normalization now comes from
  `tenancy.NormalizeHost`.

## Not done

- **`identitygin` does not read hosts from the database yet.** It lives in another module and has no database access by design. To drop the
  file, a consumer can call `Service.ListHosts` and feed the result to `NewHostMapFromSource` at start-up; a live, per-request resolver in
  `identitygin` is a change to that module and to the S1 contract of ADR 0007, which this change does not edit. Left for the owner.
- **Remote consumers** (`identityclient`) cannot read the table; they need an RPC in identity service (`contracts`).
- No ADR was written. Moving the default from a static map to the database amends ADR 0007 and belongs in the next ADR.

## Verified

| Claim | Command |
|---|---|
| The host store behaves the same in memory and Postgres | `go test ./tenancy/memory/`, `go test -p 1 ./tenancy/postgres/` (`ApplicationHosts`) |
| Read open, write scoped, resolution with no pool under RLS | `go test -p 1 ./migrations/rls/ ./tenancy/postgres/` |
| The gate accepts `host_lookup` and nothing wider | `go test -p 1 ./internal/deploycheck/` |
| Whole module | `task check`; `go test -p 1 ./...` |
