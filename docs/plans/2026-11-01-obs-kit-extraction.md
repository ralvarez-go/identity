---
status: draft
project: global
date: 2026-11-01
related: [ideas/2026-11-01-obs-kit.md, reviews/2026-11-01-reuse-audit.md, plans/2026-10-27-publish-the-ecosystem.md, ideas/2026-10-26-kit-strategy.md]
---

# `obs` kit: extraction and adoption plan

## Progress 2026-12-29
Built as `go.ralva.dev/lib/obs` (v0.2.0) in the lib consolidation instead of a standalone
`go.ralva.dev/obs` module. `metricsserver` is in use in ralvafi, ralvagym and repuestos; `obs`
logging/tracing is in use in ralvasend and uns-platform, and behind ralvagym's logging wrapper.
Remaining copies: `ralvapass/internal/observe` (`ralvapass#en4f9k`) and
`ralvafi/internal/logging` (`ralvafi#3tn1v3`).

## Scope

In: create `go.ralva.dev/obs` with the three generic pieces the apps re-implement, and migrate
the six repos that carry a copy. The idea (shape, boundaries, open questions) is
[the obs idea](../ideas/2026-11-01-obs-kit.md); this plan only orders the work and sets the exit
criteria.

Out: domain meters (the platform `pkg/obs`'s `WorkerMetrics`, `MCPMetrics`, `KVBridgeMetrics`,
`SurfaceMetrics`), the identity `Observer` port and `identityotel`, database pool metrics
(`pgkit/pgmetrics`), health endpoints (`restkit/httpx.Health`), running the listener (`svckit`),
and the module-host sweep (platform queue R153 — a new kit publishes on `go.ralva.dev` from day
one, so it does not wait for it).

## Sources (what is extracted, from where)

| Piece | Reference implementation | Also seen in |
|---|---|---|
| Logger setup and level parsing | an internal logging package in a consumer app (26) | an internal logging package in a consumer app (34), the platform's app runner package (`ParseLogLevel`) |
| Sensitive-key redaction | the platform's obs logging package (`ReplaceAttr`, ten keys) | — |
| Registry, `/metrics` handler and server | an internal metrics server in a consumer app (44) | the app (byte-identical), identity service and notifier service `internal/observe` (gin variant) |
| Tracing provider and shutdown | an internal tracing package in a consumer app (63) | the platform's obs tracing package (OLTP/HTTP, W3C propagator) |

## Ground rules

- The root package imports the standard library only; `prometheus/client_golang` lives only in
  `obs/metrics`, the OTel SDK only in `obs/tracing`. A test fails if the dependency creeps.
- **No consumer changes behavior in phase 4-6**: metric names, label sets and log keys are
  load-bearing (the app and the platform dashboards, and the platform's recorded benchmark numbers cite them). A
  rename needs its own change note and dashboard update, in the app, not here.
- Additive and reversible: each migration is one commit in one repo; rollback is `git revert`.
- `v0.x` until two apps are migrated; tag only when a consumer needs the tag (house rule).
- Publication follows
  [publish the ecosystem](../plans/2026-10-27-publish-the-ecosystem.md): vanity path, `task check`,
  signed tag, no push without the owner.
- Docs travel with the code: `README.md`, `CHANGELOG.md`, `AGENTS.md`, and `stylekit` on the kit
  itself (the audit found that none of the 30 kits runs its own style gate).

## Phases

### Phase 0 — decide the shape (blocked on the owner)

- Name: `obs` (short, collides in meaning with the consumer's domain `internal/telemetry`) vs
  `telemetry` vs `observability`. The module path is permanent.
- Layout: root + `metrics` + `tracing` (proposed) vs one package with three dependencies.
- `Setup` installs the global providers or returns them.
- Metrics listener: the kit owns `*http.Server` (today's shape) or returns an `http.Handler`.
- Log format default (text, as the app chose) and whether the redaction list takes extras.

Outcome: the answers recorded in the idea (or an ADR if the layout is contested), and
`libraries/go/obs` scaffolded: `go.mod` (`go.ralva.dev/obs`), `README.md`, `CHANGELOG.md`,
`AGENTS.md`, `Taskfile.yml`, CI, `.rsk` pins, the `stylekit` gate.

### Phase 1 — logging (root package)

Port `SetupLogging` and `ParseLevel` from the consumer's shape, `Redact` from the platform. Tests: `"warning"` →
`warn`, unknown and empty → info, casing and surrounding spaces, redaction of each of the ten keys
and of an extra key, attributes not in the list untouched.

Outcome: root package with zero third-party imports, `go test ./...` green, `stylekit` clean.

### Phase 2 — metrics (`obs/metrics`)

Port `NewRegistry` (Go + process collectors), `Handler` (`GET /metrics`, 404 elsewhere) and `Server`
(read-header timeout), plus a `Namespaced(reg, prefix)` helper for the platform's
`<ns>_<service>_<metric>_<unit>` taxonomy. Tests: the handler serves only `/metrics`; a second
`Server` on a busy port fails loudly (that is `svckit`'s job, but the error must not be swallowed);
the registry exposes the two collectors; `Namespaced` prefixes a registered counter.

Outcome: `curl /metrics` output is byte-equivalent to the consumer's for the collector lines.

### Phase 3 — tracing (`obs/tracing`)

Port `Setup(ctx, Config{Service, Version, Endpoint, Insecure, SampleRatio, Headers})
(Shutdown, error)` from the app, add the unconditional W3C propagator (the platform's reasoning) and a
`Carrier` for NATS headers. Tests: `Setup` with no endpoint succeeds and `Inject` writes nothing;
with a fake exporter, a span is flushed on `Shutdown`; the propagator is installed even when
tracing is off.

Outcome: package imports only the OTel SDK; no global provider is replaced when `Setup` returns
providers (per phase 0).

### Phase 4 — first consumer: the app

One commit: `internal/logging` and `internal/metricsserver` deleted, `bootstrap` calls the kit,
`go.mod` gains `go.ralva.dev/obs`. Gate: `task check`, `curl /metrics` on the local stack shows
the same series (`app nats metrics`, `app audit metrics`, `go_*`, `process_*`), and the logs keep their
keys.

Outcome: 70 LOC and two packages gone; the kit proven in production shape.

### Phase 5 — the rest, one repo per commit

| Order | Repo | Deletes | Watch |
|---|---|---|---|
| 5a | the app | `internal/{logging,metricsserver}` (78) | same dashboards as the app |
| 5b | the app | `internal/{metrics,tracing}` (154) | the OTLP endpoint config moves to `tracing.Setup` |
| 5c | identity service | `internal/observe` (62) | gin middleware stays; only the registry/handler move |
| 5d | notifier service | `internal/observe` (115) | ditto |
| 5e | the platform | the generic half of `pkg/obs` (logger, registry, tracer), `ParseLogLevel` in `pkg/apprun` | domain meters stay; the tree's own package boundaries (`pkg/obs` is a module) mean the go.mod changes too |

Each: the copy is deleted in the same commit that adds the call, no metric or log key changes
without a note, and the repo's backlog row is ticked.

Outcome: nine copies gone; six `go.mod`s require `go.ralva.dev/obs`.

### Phase 6 — release and close

Tag `v0.2.0` (or `v1.0.0` if phase 0 settled the API), publish per the ecosystem plan, update
`CHANGELOG.md`, move the ledger row in
[the kit strategy](../ideas/2026-10-26-kit-strategy.md) to Done, and close platform queue R152.

## Exit criteria

- [ ] `go.ralva.dev/obs` tagged and resolvable from a clean directory with `GOWORK=off`.
- [ ] Root package stdlib-only, enforced by a test; `metrics` and `tracing` are the only packages
      importing Prometheus and the OTel SDK.
- [ ] The nine copies are deleted: no `internal/{logging,metricsserver,observe,metrics,tracing}` in
      the six repos, and `pkg/obs` keeps only domain meters.
- [ ] No dashboard query changed, and no log key changed without a change note in the app.
- [ ] `stylekit` runs on the kit; its CI covers Linux and the race detector.
- [ ] The R152 row and the ledger row are closed, and the six backlogs record the adoption.

## Risks

- **Metric names are load-bearing.** The kit must not impose names; it provides the registry and
  the server, nothing else. Anything else risks the dashboards and the platform's recorded benchmarks.
- **Log keys are scraped.** A key rename silently breaks a query; forbid it in this plan.
- **Global OTel install** makes tests order-dependent in one process; prefer returning providers.
- **Redaction is a security control**: port the platform's list verbatim, and test each key. A redaction
  regression is worse than the duplication this plan removes.
- **Six migrations in one change** would hide a regression; one repo per commit, each revertible.
