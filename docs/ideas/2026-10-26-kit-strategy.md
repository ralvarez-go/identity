---
status: draft
project: global
date: 2026-10-26
related: [adr/0001-feature-modules-own-slice-ports-and-migrations.md, adr/0003-shared-outbox-kit.md, ideas/2026-10-26-identity-as-a-framework.md, ideas/2026-11-01-audit-kit.md, ideas/2026-11-01-cache-kit.md, ideas/2026-11-01-obs-kit.md, plans/2026-11-01-audit-kit-extraction.md, plans/2026-11-01-obs-kit-extraction.md, plans/2026-10-26-better-auth-adoption.md]
---

# Kit strategy: families, stability, and what to extract next

How to handle the sibling kits in `libraries/go` now that `identity` is getting a module
shape. No commitment. It lives in this repo because there is no cross-kit docs home; the
shared platform queue is the identity service's project backlog, and this may belong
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
| Outbox (queue and ordered relay) | notifier (two tables), the consumer apps `auditbus`, identity events | ADR 0003, proposed |
| Adapter conformance tests | notifier transports (has a suite), notifier Postgres and memory adapters (backlog item), identity `user`, `auth`, `pat` and `tenancy` (suite per slice, run by both adapters) | Done 2026-10-27; part of plan item D4 |
| In-memory test doubles | `email` and the notifier have them; identity has `user/memory`, `auth/memory`, `pat/memory`, `tenancy/memory` and `identitytest` | Done 2026-10-27, plan item D1 |
| Migration runner | `pgkit/migrate` already shared; `webpush` ships its own `migrate/` | Check whether `webpush` can use `pgkit`'s |
| Audit trail (envelope, ordered publish per aggregate, park and retry, metrics) | the app `internal/auditbus` (1,318) and the consumer's (989, 60 % identical), identity service `identity/{audit,appaudit}`, the notifier's event relay on `outbox` | Idea: [audit kit](2026-11-01-audit-kit.md); plan: [extraction](../plans/2026-11-01-audit-kit-extraction.md). Module vs a package inside `outbox` is the open decision |
| Cache-aside over Valkey | the app `internal/cache` only (five uses inside one repo) | Idea: [cache kit](2026-11-01-cache-kit.md). Not extracted and no plan: the second consumer does not exist yet |
| Process observability (slog setup and redaction, Prometheus registry and `/metrics` listener, OTel provider, W3C propagator) | the consumer apps `internal/{logging,metricsserver}`, the app `internal/{metrics,tracing}`, identity service and notifier service `internal/observe`, the platform `pkg/obs` | Implemented as `go.ralva.dev/lib/obs` (v0.2.0; module split folded into the lib consolidation). `notifier`/`ralvasend` and the platform use it directly; `ralvafi`, `ralvagym` and `repuestos` consume `lib/obs/metricsserver` (their remaining wrappers are tracked in repo backlogs). Open: `ralvapass` `internal/observe` (`ralvapass#en4f9k`) and `ralvafi` `internal/logging` (`ralvafi#3tn1v3`). Plan: [extraction](../plans/2026-11-01-obs-kit-extraction.md) |

## Facts corrected in the repos (2026-10-27)

- `identity/AGENTS.md` and `doc.go` now list every slice and the six consuming projects.

## Open questions

- Where do cross-kit docs and the ledger live: the platform queue in identity service, or a
  new repo?
- Should each kit's `AGENTS.md` state its tier, so the stability rule is visible where the
  change is made?
- Should existing capability kits (`email`, `webpush`) be audited against the anatomy, or only
  new ones follow it?
