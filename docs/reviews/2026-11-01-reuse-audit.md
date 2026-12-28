---
status: done
project: global
date: 2026-11-01
related: [designs/2026-10-31-outbox-and-notifier-libraries.md]
---

# Reuse audit across the repos: duplicated code and kits to extend (2026-11-01)

What the owner asked: check every personal project and the libraries between themselves, and say
which house kits each repo could take or extend so the copies stop. Scope: the Go and web
libraries and the personal project repositories (16 Go repos measured).

Method: every `go.mod` in those trees (direct requires only, no `// indirect`), the package
inventory per repo, a SHA-256 per directory for byte copies, and a Jaccard of normalised source
lines for copies that drifted. Generated code (`gen/`, `*.pb.go`, sqlc), `node_modules`, `vendor`,
`testdata` and `.claude/worktrees` are excluded from the measurements (the last one is reported
separately because it inflates a repo on disk).

> Revised 2026-12-28 for publication: the per-repository names were removed so this library can be
> published without naming private apps. Each repository still carries its own rows for the part
> that concerns it in its own backlog; this document is the cross-reference and the kit-side
> outcome.

## Numbers

- 16 Go repos in scope (~341k LOC without tests) against 30 kits (92k LOC without tests, 65k with).
- 10 of the 16 consume kits; 6 consume none (mostly single-purpose or embedded/TinyGo repos).
- 8 repos still require `github.com/ralvarezdev/*` modules, in some cases mixed with
  `go.ralvarez.dev` in the same `go.mod`.
- Kits with no consumer: `protokit`, `ports`, `identityotel`, `notifier` (archived 2026-11-01) and
  `repokit` (used only as a tool by identity).

## Duplication found

The table records the pattern and the measured evidence; the repository each row concerns carries
the actionable version in its own backlog.

| What | Where | Evidence |
|---|---|---|
| Origin infra copied between two apps | `internal/{auditbus,identitymirror,metricsserver,logging}` | Jaccard 0.60 / 0.76 / 1.00 / 0.62; 1,318 vs 989 LOC in the audit bus |
| The identity seam copied per app | `internal/identityport`, `internal/identitymirror`, `internal/identityfake` in three apps | same interface, three subsets; the port's own doc says the method names are the library's |
| One app reimplements 10 of its 14 `pkg/` packages | `testinfra` 563, `problemdetails` 183, `svcconfig`+`config` 189, `natsutil` 145, `aclclient` 140, `httpmw` 82, `apprun` 75, `timeparse` 70, `validation` 66 | each maps to `pgkit/pgtest`, `restkit/problem`, `viperkit`, `natskit`, `restkit/client`, `restkit/httpx`, `svckit`, `corekit`, `corekit.Issue` |
| An app's control plane against the kit | `identity/` 130 files, 14,482 LOC, imported by 45 files | pools, applications, members, service accounts, keys and tokens exist again in `org/`, `serviceaccount/`, `pat/`, `admin.go`; `identity/library/` bridges the same concepts onto v2 `tenancy` |
| One app keeps the delivery domain in its tree | `notifier/` 87 files, 11,819 LOC | the archived `go.ralvarez.dev/notifier` v0.1.0 is that package minus `dispatch/` and `transport/`; `postgres/db` is byte-identical (2,261 LOC) |
| Observability reimplemented per app | `internal/{logging,metricsserver}`, `internal/{metrics,tracing}`, `internal/observe`, `pkg/obs` across six repos | nine copies across six repos; the two metrics servers are byte-identical |
| The style gate copied | `internal/stylecheck` in 5 repos | 50 identical lines over `stylekit` |
| The layer gate copied | `internal/archtest` in three apps | 483 / 373 / 301 LOC of the same `go/build` walk |
| Shared config sections | three apps: 660, 518, 702 lines | same `identity.go`, `nats.go`, `metrics.go`, `notifier.go`, `secrets.go` file sets |
| One app's transport adapters written by hand | a `*rest` 1,199 (own `recovery.go`, `requestid.go`, `middleware.go`), a `*mcp` 1,187, a `*connect` 931, `protocolmcp` 753 | `restkit/httpx`, `mcpkit`, `connectrpckit` |
| One app's leftovers | `pkg/backoff` 75, `pkg/supervise` 262 (a wrapper over `resilience/supervise`) | `resilience/backoff`. Its `internal/telemetry` is domain (sensor aggregation), not observability, and the repo has no Prometheus today |
| Frontend copy | one app's vendored `charts` | 25 files differ from `libraries/web/charts` |
| Kit inside a kit | `protokit` | the same four `common/v1` protos and `gen/go` as `contracts`, no consumer |

Also, on disk and not in git: one repo's `.claude/worktrees/` holds four full checkouts (473
directories, ~124k LOC) against a repo of 46k.

## What this turned into

Every repo carries its own rows for the part that concerns it in its own backlog, plus a new
backlog where a kit needs an extension (`restkit`, `corekit`, `viperkit`, `stylekit`, `pgkit`,
`repokit`, `contracts`, `identity`, `notifier`, `mcpkit`, `identityclient`, `ports`, `identityotel`,
and `protokit`'s retirement). The three new modules the audit found are recorded as ideas:
[obs](../ideas/2026-11-01-obs-kit.md), [audit](../ideas/2026-11-01-audit-kit.md) and
[cache](../ideas/2026-11-01-cache-kit.md), all listed in the [kit strategy](../ideas/2026-10-26-kit-strategy.md)
ledger.

Three decisions gate most of the work and belong to the owner: one module host (R153), the `obs`
kit (R152) and the identity seam (R151). The rest is mechanical once those land.