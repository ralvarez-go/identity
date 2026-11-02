---
status: done
project: global
date: 2026-11-01
related: [designs/2026-10-31-outbox-and-notifier-libraries.md]
---

# Reuse audit across the repos: duplicated code and kits to extend (2026-11-01)

What the owner asked: check every personal project and the libraries between themselves, and say
which house kits each repo could take or extend so the copies stop. Scope: `libraries/go`,
`libraries/web` and `projects/{finance,plc,ralvarez,repuestos-edge,teamsteelbot,teamvoltimor,thesis}`.
**`automation-labs` is out of scope by the owner's call**: that cluster is audited apart.

Method: every `go.mod` in those trees (direct requires only, no `// indirect`), the package
inventory per repo, a SHA-256 per directory for byte copies, and a Jaccard of normalised source
lines for copies that drifted. Generated code (`gen/`, `*.pb.go`, sqlc), `node_modules`, `vendor`,
`testdata` and `.claude/worktrees` are excluded from the measurements (the last one is reported
separately because it inflates a repo on disk).

## Numbers

- 16 Go repos in scope (~341k LOC without tests) against 30 kits (92k LOC without tests, 65k with).
- 10 of the 16 consume kits; 6 consume none (`m2p`, `desaparecidos-venezuela`, `strucgo`,
  `strucgo-runtime`, `klevor` — which has its own TinyGo family).
- 8 repos still require `github.com/ralvarezdev/*`: identity-service (16 modules), ralvagym (17,
  mixed with `go.ralvarez.dev` in the same `go.mod`), uns-platform (4), vtitan (5), ralvaskills and
  ralvaskills-executor-port (3 each), repuestos-edge-insiders (2), klevor (TinyGo).
- Kits with no consumer: `protokit`, `ports`, `identityotel`, `notifier` (archived 2026-11-01) and
  `repokit` (used only as a tool by identity).

## Duplication found

| What | Where | Evidence |
|---|---|---|
| Origin infra copied between finance and ralvagym | `internal/{auditbus,identitymirror,metricsserver,logging}` | Jaccard 0.60 / 0.76 / 1.00 / 0.62; 1,318 vs 989 LOC in the audit bus |
| The identity seam copied per app | `internal/identityport` (finance 142, repuestos 132, ralvagym `identityapi` 225), `internal/identitymirror` (finance 681, ralvagym 794), `internal/identityfake` (ralvagym 319) | same interface, three subsets; the port's own doc says the method names are the library's |
| `uns-platform` reimplements 10 of its 14 `pkg/` packages | `testinfra` 563, `problemdetails` 183, `svcconfig`+`config` 189, `natsutil` 145, `aclclient` 140, `httpmw` 82, `apprun` 75, `timeparse` 70, `validation` 66 | each maps to `pgkit/pgtest`, `restkit/problem`, `viperkit`, `natskit`, `restkit/client`, `restkit/httpx`, `svckit`, `corekit`, `corekit.Issue` |
| identity-service's control plane against the kit | `identity/` 130 files, 14,482 LOC, imported by 45 files | pools, applications, members, service accounts, keys and tokens exist again in `org/`, `serviceaccount/`, `pat/`, `admin.go`; `identity/library/` bridges the same concepts onto v2 `tenancy` |
| notifier-service keeps the delivery domain in its tree | `notifier/` 87 files, 11,819 LOC | the archived `go.ralvarez.dev/notifier` v0.1.0 is that package minus `dispatch/` and `transport/`; `postgres/db` is byte-identical (2,261 LOC) |
| Observability reimplemented per app | finance + ralvagym `internal/{logging,metricsserver}`, repuestos `internal/{metrics,tracing}`, identity-service `internal/observe` 62, notifier-service `internal/observe` 115, uns-platform `pkg/obs` 457 | nine copies across six repos; the two metrics servers are byte-identical |
| The style gate copied | `internal/stylecheck` in 5 repos | 50 identical lines over `stylekit` |
| The layer gate copied | `internal/archtest` in finance, ralvagym, repuestos | 483 / 373 / 301 LOC of the same `go/build` walk |
| Shared config sections | finance 660, ralvagym 518, repuestos 702 | same `identity.go`, `nats.go`, `metrics.go`, `notifier.go`, `secrets.go` file sets |
| `uns-platform` transport adapters written by hand | `unsrest` 1,199 (own `recovery.go`, `requestid.go`, `middleware.go`), `unsmcp` 1,187, `unsconnect` 931, `protocolmcp` 753 | `restkit/httpx`, `mcpkit`, `connectrpckit` |
| vtitan leftovers | `pkg/backoff` 75, `pkg/supervise` 262 (a wrapper over `resilience/supervise`) | `resilience/backoff`. Its `internal/telemetry` is domain (sensor aggregation), not observability, and the repo has no Prometheus today |
| Frontend copy | `ralvagym/web/demo-kit/.../vendor/charts` | 25 files differ from `libraries/web/charts` |
| Kit inside a kit | `protokit` | the same four `common/v1` protos and `gen/go` as `contracts`, no consumer |

Also, on disk and not in git: `repuestos-edge-insiders/.claude/worktrees/` holds four full
checkouts (473 directories, ~124k LOC) against a repo of 46k.

## What this turned into

Every repo carries its own rows for the part that concerns it: finance L23-L28, the platform queue
R150-R155, notifier-service's three rows, ralvagym's workstream J, repuestos' reuse rows, a new
backlog in uns-platform, vtitan, the small ralvarez repos, and in the kits that need an extension
(`restkit`, `corekit`, `viperkit`, `stylekit`, `pgkit`, `repokit`, `contracts`, `identity`,
`notifier`, `mcpkit`, `identityclient`, `ports`, `identityotel`, and `protokit`'s retirement).
The three new modules the audit found are recorded as ideas: [obs](../ideas/2026-11-01-obs-kit.md),
[audit](../ideas/2026-11-01-audit-kit.md) and [cache](../ideas/2026-11-01-cache-kit.md), all listed in the
[kit strategy](../ideas/2026-10-26-kit-strategy.md) ledger.

Three decisions gate most of the work and belong to the owner: one module host (R153), the `obs`
kit (R152) and the identity seam (R151). The rest is mechanical once those land.
