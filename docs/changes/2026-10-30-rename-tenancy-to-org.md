---
status: done
project: identity
date: 2026-10-30
related: [adr/0009-tenants-above-pools.md, designs/2026-10-29-tenants-above-pools.md, adr/0001-feature-modules-own-slice-ports-and-migrations.md]
---

# `tenancy` becomes `org`

First step of the sequence in [ADR 0009](../adr/0009-tenants-above-pools.md): the mechanical rename, in its own commit, with no change of behavior. The slice that owns pools, applications, memberships, hosts and the pool settings is now `org`; the `Tenant` entity and the tenant tables arrive in later steps.

## What changed

- **Packages.** `identity/v2/tenancy` → `identity/v2/org`, with `org/postgres`, `org/memory` and `org/storetest`. The package clause, every import and every qualifier (`tenancy.Pool` → `org.Pool`) follow. **Breaking for every importer**; no other module of the workspace imported it.
- **Error messages.** The prefix `tenancy:` of the sentinel errors reads `org:`. Match errors with `errors.Is`, not with their text.
- **`identitytest`.** `WithTenancyStore` → `WithOrgStore`; the `Tenancy` fields of the harness and of `MultiPool` → `Org`.
- **Tooling.** `sqlc.yaml` paths, the `slices` list of `internal/archtest`, `AGENTS.md`, `README.md` and the guides; the generated code under `org/postgres/db` was regenerated (`sqlc diff` is clean).
- **Unchanged.** Everything else: names inside the slice (`Pool`, `Application`, `Membership`), SQL, migrations, the database tables and the behavior. `Membership` keeps its name (ADR 0009, decision 5).

## Not renamed

The historical documents (`docs/changes/`, `docs/reviews/`, `docs/archive/`, the plans and the older designs) still say `tenancy`: they describe the module as it was named then. Read `tenancy` there as `org`.

## Verified

`task check` (build, vet, lint, `sqlc diff`) and `go test -p 1 ./...` pass; `internal/archtest` is green with the new slice name.
