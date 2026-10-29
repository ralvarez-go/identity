---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-tenant-resolution.md, designs/2026-10-29-multi-pool-hardening.md, plans/2026-10-29-multi-pool-hardening.md]
---

# L0-14: the host map and the application source

## Why

The host → application map was built from four fields copied into configuration, and
`identitygin` called it `Tenant`/`Tenants`. That conflated three different things: the
**pool** (the identity directory and data boundary), the **host map** (the host →
application route) and a **business tenant** (an organization or a deployment grouping, not
modeled). L0-14 gives the map a correct name and a source port, and ships the static (S1)
source without reading the database from the transport.

## What changed

- **`identitygin` rename (breaking for its consumers).**
  - `Tenant` → `HostApplication`
  - `Tenants` → `HostMap`
  - `NewTenants` → `NewHostMap`
  - `Tenants.Tenant(host)` → `HostMap.Lookup(host)`
  - `ErrTenants` → `ErrHostMap`
- **The source port.** `ApplicationIdentity{ID, Code, Pool}` and
  `ApplicationSource.Lookup(ctx, appID)`. The transport never imports a database package and
  never opens a DSN.
- **The builder.** `HostRef{Host, AppID}` and `NewHostMapFromSource(ctx, source, refs...)`:
  it resolves each application, asserts the returned id equals the declared one, requires a
  non-empty code and pool, and then applies the host rules of `NewHostMap` (normalization,
  duplicates, non-empty map).
- **S1 static source.** `StaticApplicationSource` and `NewStaticApplicationSource` map
  application id → `ApplicationIdentity` from deployment configuration. S2 (platform read at
  boot) and S3 (service-account self-lookup) remain optional consumer sources; neither is
  implemented here.
- **Tests.** `identitygin/hostmap_test.go` covers the renamed constructor, the middleware,
  the builder (valid, unknown, wrong id, empty code/pool, source failure, duplicate host,
  empty refs, nil source) and the static source (valid, unknown, duplicate, missing field).

## Not done here

- `identity validate --mapping` (L0-15) is the deploy-time check that reads the application
  rows with the platform role. L0-14 does not read the database.
- S2/S3 are not shipped. A deployment that wants them writes a small `ApplicationSource`
  adapter in its composition root.

## Compatibility

- `identitygin.Tenant`/`Tenants`/`NewTenants` are gone. A consumer updates to
  `HostApplication`/`HostMap`/`NewHostMap` and `Lookup`; the fields are unchanged.
- The map is host → application, not a business tenant. A pool is the identity directory and
  data boundary; a business tenant is an organization (future `org/`) or a deployment
  grouping. `auth.Config` remains per instance.

## Verification

- `cd identitygin && go test -race -count=1 ./...` (with the temporary `libraries/go/go.work`
  while identitygin pins the last identity release).
- `cd identitygin && golangci-lint run ./...` (0 issues).
- `go test -p 1 ./... -count=1` in `identity`.
- `python3 -I .claude/skills/docs-architect/scripts/docs_lint.py docs`.
