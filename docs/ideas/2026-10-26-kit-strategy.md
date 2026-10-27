---
status: draft
project: global
date: 2026-10-26
related: [adr/0001-feature-modules-own-slice-ports-and-migrations.md, adr/0003-shared-outbox-kit.md, ideas/2026-10-26-identity-as-a-framework.md, plans/2026-10-26-better-auth-adoption.md]
---

# Kit strategy: families, stability, and what to extract next

How to handle the sibling kits in `libraries/go` now that `identity` is getting a module
shape. No commitment. It lives in this repo because there is no cross-kit docs home; the
shared platform queue is `identity-service/docs/backlog/platform.md`, and this may belong
there instead.

## Three families, not one framework

| Family | Kits | Treatment |
|---|---|---|
| Serving | `corekit`, `restkit`, `ginkit`, `grpckit`, `connectrpckit`, `svckit`, `resilience`, `ratelimit` | Already a layered stack; `corekit` is the shared error vocabulary. Leave alone. |
| Capability | `identity`, `email`, `webpush`, `notifierclient`/notifier, `identityclient` | One anatomy: a root package of ports and types with no third-party imports, adapters as sibling packages, optional migrations with their own version table, optional client. [ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md) is its first statement; `webpush` already ships its own `migrate/`. |
| Tooling | `stylekit`, `termkit`, `ports`, `tick`, `viperkit`, `sqlitekit`, `pgkit` | Nothing to unify. |

Do not build a shared module-registration API for the capability family until a second
module follows the anatomy. A written convention is enough until then.

## Stability by use

Modules that require each kit in their `go.mod` on 2026-10-26. Nested modules and `-bus`
variants count separately, and the figures are approximate.

| Tier | Kits (modules requiring them) | Rule |
|---|---|---|
| Foundation | `corekit` (26), `svckit` (about 30), `pgkit` (13), `grpckit` (13), `restkit` (11), `email` (11), `contracts` (9), `connectrpckit` (9), `viperkit` (9), `stylekit` (9) | Additive only; deprecate with a window; a major version only on purpose. |
| Capability | `identity` (12), `ratelimit` (8), `ginkit` (8), `webpush` (7), `resilience` (7), `mcpkit` (7), `identityclient` (6), `identitygin` (6), `notifierclient` (5), `tick` (5), `natskit` (4) | Evolve with their consumers; breaking changes need a changelog entry and a migration note. |
| Narrow | `termkit` (9, CLIs only), `sqlitekit` (4, two projects) | May break. |
| No Go importers | `ports` (a CLI), `protokit` (a proto module) | Expected, not a finding. |

## The notifier

- It is a deployable service, not a library, but it has two reusable parts: the **channel
  adapters** (mail, web push, logging) behind a send-and-classify seam (`IsPermanent()`,
  per-application sender), and the **outbox** (extraction in [ADR 0003](../adr/0003-shared-outbox-kit.md)).
- A new channel (SMS, mobile push, a webhook, an in-app inbox) is an adapter and no engine
  change. Add one only when an application needs it.
- Keep it delivery only. Its README puts policy (rules, preferences, the sent-reminder
  record) in the owning application, and that boundary is worth keeping; a Novu-style
  workflow product with templates, digests and preferences is out.

## Embedded or remote behind one port

`identity` (in-process) and `identityclient` (remote), and `email.Mailer` with
`notifierclient`, let an application swap the implementation by changing one value. Worth
naming as a pattern, and worth running the same behavioural suite against both modes.

## Extraction ledger

Extract only when a second consumer exists. Candidates now:

| Candidate | Consumers today | State |
|---|---|---|
| Outbox (queue and ordered relay) | notifier (two tables), finance and ralvagym `auditbus`, identity events | ADR 0003, proposed |
| Adapter conformance tests | notifier transports (has a suite), notifier Postgres and memory adapters (backlog item), identity Postgres and memory stores (none yet) | Plan item D4 |
| In-memory test doubles | `email` and the notifier have them; identity has only `auth/memory` | Plan item D1 (`identitytest`) |
| Migration runner | `pgkit/migrate` already shared; `webpush` ships its own `migrate/` | Check whether `webpush` can use `pgkit`'s |

## Facts to correct in the repos

- `identity/AGENTS.md` says its consumers are finance and ralvagym. By `go.mod` they are six
  projects (finance-platform, ralvagym, repuestos-edge-insiders, identity-service,
  notifier-service and the thesis uns-platform), plus `identityclient` and `identitygin`.
- `AGENTS.md` and `doc.go` describe the slices as `user`, `auth` and `pat`; `tenancy`,
  `serviceaccount` and `scope` exist and the README lists them.

## Open questions

- Where do cross-kit docs and the ledger live: the platform queue in `identity-service`, or a
  new repo?
- Should each kit's `AGENTS.md` state its tier, so the stability rule is visible where the
  change is made?
- Should existing capability kits (`email`, `webpush`) be audited against the anatomy, or only
  new ones follow it?
