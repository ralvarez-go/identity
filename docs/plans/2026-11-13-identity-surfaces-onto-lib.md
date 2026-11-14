---
status: draft
project: identity
date: 2026-11-13
related:
  - designs/2026-06-19-identity-architecture-spec.md
---

# The identity surfaces: what stays in the framework, what belongs to the deployment

`identity` is a **framework**: domain types, stores, tokens, the JWT verifier, migrations, test
doubles, the `Observer` port, and an ops CLI. It has no wire format, no HTTP framework and no client.

`ralvapass` is **one implementation** of it, and the only thing that owns the API: it holds the
service, the contracts it speaks, and therefore the client that calls them.

`identityclient`, `identitygin` and `identityotel` are three repositories today, published against the
retired `go.ralva.dev/<kit>` paths. They do not belong in the same place, and this plan says which is
which.

## The rule that decides it

> A module lives with the thing it is a surface *of*. The framework owns what works without a
> deployment; the deployment owns what only exists because it is running.

`identity/v3` compiles and is useful with no service in sight — that is the framework. A client that
speaks `identityv1`, a sign-in route that calls it, a conformance suite that drives it against the
real server: none of those exist without ralvapass.

## Target layout

```
identity/                        THE FRAMEWORK — generic, no wire, no client
  identity/v3                    domain: types, stores, tokens, JWT verifier, migrations,
                                 test doubles, Observer port, ops CLI
  identity/otel                  adapts the Observer port to OpenTelemetry
  identity/gin                   middleware only: RequireAuth, claims, cookies, CSRF, audit
                                 (imports the domain, gin, ginkit, restkit — never the client)

ralvapass/                       THE DEPLOYMENT — owns the API
  cmd/{identity-server,identity-bench}
  identity/                      the service: handlers, pools, applications, REST admin
  internal/                      private helpers, including internal/conformance
  client/                        go.ralva.dev/ralvapass/client         the port
    wire/                        go.ralva.dev/ralvapass/client/wire    conversion, errors, cache
    connectrpc/                  go.ralva.dev/ralvapass/client/connectrpc
    grpc/                        go.ralva.dev/ralvapass/client/grpc
    rest/                        go.ralva.dev/ralvapass/client/rest
  gin/                           go.ralva.dev/ralvapass/gin            the sign-in flows

contracts (ralvarez-apis)        the published language — proto + generated Go, owned by neither side
```

## Why each one lands where it does

**`identity/otel` → framework.** It adapts the library's `Observer` port to the OpenTelemetry API. It
imports `identity/v3` and otel, nothing else. Any deployment of the framework wants it, and it means
nothing without the framework.

**`identity/gin` → framework, middleware only.** Today's root package imports `identity/v3`, `gin`,
`ginkit` and `restkit/problem` — no client, no contracts. It verifies a request against the library's
own verifier and puts claims in the context. That is a library adapter, like `lib/http/gin`.

**`ralvapass/gin` → deployment, the flows.** `identitygin/flows` is the only part that imports the
client: sign-in, second factor, passkey, refresh, logout, password reset — the routes an app mounts
for its own frontend, proxied to the service. That is the deployment's user-facing surface, delivered
as a library. It is also why it was the only thing importing `contracts` (in a test), which disappears
with the move.

**`ralvapass/client/*` → deployment.** The client speaks `identityv1`; only ralvapass implements it.
The port, the conversion and the three transports are the service's published Go surface, the same way
its handlers are its published wire surface.

**Not `pkg/`.** A module's path is the repository root plus its directory, so the client is
`go.ralva.dev/ralvapass/client` at `client/` — `pkg/client` would make every caller type
`go.ralva.dev/ralvapass/pkg/client`. The repository has no `pkg/` today and does not need one: four
directories whose names already say what they are, at the root beside `cmd/`, `identity/` and
`internal/`, is the same shape `lib` and this repository's framework use.

**`contracts` stays where it is.** It is the published language: the service compiles against it, the
client compiles against it, and other services use its `common/v1` and their own schemas. Moving it
into either side would make the other depend on that side.

## Phases

### Phase 1 — split and move (unblocks the consumer migration)

1. `identitygin` splits: the middleware root → `identity/gin`; `flows/` → `ralvapass/gin`.
2. `identityotel` → `identity/otel`.
3. `identityclient` → `ralvapass/client` (+ `client/connectrpc`; the facade becomes the port).
4. All of them rewritten onto `go.ralva.dev/lib`.
5. Fix `flows/rest_test.go` (it imports `identityclient/rest`, removed in v0.20) while it moves.
6. Tag: `identity/v3` unchanged; `identity/gin`, `identity/otel`, `ralvapass/client`,
   `ralvapass/client/connectrpc`, `ralvapass/gin`.

Exit: the three blocked consumers in `lib`'s backlog (`ralvafi`, `ralvagym`, `ralvapass`) build and
test against `go.ralva.dev/lib`; and an archtest in the identity repository asserts that the
**framework modules** import none of `contracts`, `connect`, `grpc` or the client.

### Phase 2 — the port is the contract

`client` becomes the interface every caller depends on, and the app-side copies go.

- `connectrpc.New` returns a value satisfying the port.
- Each app replaces its `internal/identitysvc` / `internal/identityapi` with the port.
- The domain ⇄ wire assertions (`compat_test.go`) move to `client/wire`.

Exit: no app declares its own identity interface.

### Phase 3 — gRPC

`contracts` already generates `identity/v1/*_grpc.pb.go`, so this is an adapter over `client/wire`.

- `client/grpc`: `grpc.NewClient` + the generated service client, same credentials, same local
  verification, same cache.
- Parameterise `conformance` over the transports.

Exit: one suite, two adapters, both green.

### Phase 4 — REST (a decision first)

The service's REST surface is management only (`ralvapass/identity/rest`: application, oauth, pool,
serviceaccount). There is no public REST API for sign-in, accounts or PATs.

- **Narrow**: `client/rest` is the management client. Cheap, useful, no new server surface.
- **Widen**: expose the public API over REST first. Expensive.

Recommendation: narrow now, widen only if a caller cannot use gRPC or Connect.

### Phase 5 — release

`identity/v3` does not move. Tag `identity/gin` and `identity/otel`, then `ralvapass/client`,
`client/wire`, each transport, `ralvapass/gin`. `ralvapass` the service is a consumer of the framework,
not a dependent of these modules, and needs nothing for phases 2–4.

## Risks

- **Splitting `identitygin` touches its callers twice** (the import path and the package split). Do it
  in the same change as the path rename so each app is edited once.
- **`ralvapass` gains library modules**, so its repository now releases both a deployable and
  libraries. Keep the deployable's tags (`vX.Y.Z`) separate from the modules' (`client/vX.Y.Z`).
- **Two transports can drift.** The conformance suite is the guard, not the conversion code.
- **The apps' own ports are load-bearing today** (ralvafi's `identitysvc` has ~20 methods). Phase 2 is
  mechanical but wide.

## Out of scope

- The domain's shape, its `v3` major, the schema in `contracts`.
- `lib`'s modules; this plan only consumes them.
- The pgx hold: `identity/v3` still has to implement `BatchResults.Tx` before the estate can move past
  pgx 5.11 (`lib` backlog `4tw613`).
