---
status: draft
project: identity
date: 2026-11-13
related:
  - designs/2026-06-19-identity-architecture-spec.md
---

# The identity surfaces: one repo, eight modules, three transports

`identityclient`, `identitygin` and `identityotel` are three single-module repositories published
against the retired `go.ralva.dev/<kit>` paths. They move into this repository, and the client gains
transports: ConnectRPC today, gRPC and (scoped) REST next.

The domain library is untouched: `go.ralva.dev/identity/v3` keeps no wire format, no framework and no
protobuf. Everything below it is an adapter around it.

## Target layout

```
identity/                      go.ralva.dev/identity/v3        domain, no wire, no framework
  client/                      go.ralva.dev/identity/client    the port: interfaces, Config, errors
    wire/                      go.ralva.dev/identity/client/wire        conversion, error mapping, cache
    connectrpc/                go.ralva.dev/identity/client/connectrpc  Connect transport
    grpc/                      go.ralva.dev/identity/client/grpc        gRPC transport
    rest/                      go.ralva.dev/identity/client/rest        REST transport (see phase 4)
  gin/                         go.ralva.dev/identity/gin       middleware + sign-in flows
  otel/                        go.ralva.dev/identity/otel      adapts the library's Observer port
```

Eight modules, one tag line each. The rank is the same as `lib`'s: the domain imports nothing here;
`client` imports the domain; `client/<transport>` imports `client` and `client/wire`; `gin` imports
`client`; `otel` imports only the domain.

## Decisions

1. **The port lives in `identity/client`.** One interface per capability the callers use today
   (`Auth`, `Accounts`, `PATs`, `Access`), plus `Config` and the sentinel errors. The deprecated
   facade (`Client = connectrpc.Client`) disappears with it. This is what `ry1w3j` was asking: with
   the port here, an app no longer declares its own `internal/identitysvc`.
2. **A transport is a module named for its protocol**, `client/<protocol>` — the same rule as
   `lib`'s `http/gin`, `rpc/grpc`, `client/rest`.
3. **`client/wire` holds what every transport needs**: the message ⇄ domain conversion, the error
   mapping and the PAT/permission cache. Separate modules cannot share `internal/`, and duplicating
   `convert.go` three times is how the transports drift apart.
4. **`gin` and `otel` stay siblings, not subpackages of `client`.** `gin` adds gin, `ginkit` and
   `restkit`; `otel` adds the OpenTelemetry SDK. Folding either into `client` puts a framework or a
   tracing SDK in every consumer's graph.
5. **`gin` drops `contracts`.** Its `flows` call the service through the client port; only the broken
   `flows/rest_test.go` imports the generated Connect client today.
6. **The domain stays proto-free.** No `.proto`, no `contracts`, no direct protobuf in
   `identity/v3` — the conversion is `client/wire`'s job and the service's.

## Phases

### Phase 1 — move and rename (unblocks the consumer migration)

`identityclient` → `identity/client` (+ `identity/client/connectrpc`), `identitygin` → `identity/gin`,
`identityotel` → `identity/otel`, all rewritten onto `go.ralva.dev/lib`.

- Split the facade: root becomes the port, `connectrpc` the implementation.
- Fix `flows/rest_test.go` (it imports `identityclient/rest`, removed in v0.20) and drop `contracts`
  from `gin`'s `go.mod`.
- Tag all four modules and rewrite the callers.

Exit: `go build ./...` in each module; the three blocked consumers in `lib`'s backlog (`ralvafi`,
`ralvagym`, `ralvapass`) build and test against `go.ralva.dev/lib`.

**And an archtest that pins the property this repository exists to keep**: the domain module must not
import `contracts`, `connect`, `grpc`, `gin`, `ginkit`, `restkit` or `otel`. The rule is per *module*,
not per repository — the client and its transports need `contracts`, the domain never does, and only a
test makes that true tomorrow.

### Phase 2 — the port is the contract

Make `client` the interface every caller depends on, and delete the app-side copies.

- `connectrpc.New` returns a value satisfying the port.
- Each app replaces its `internal/identitysvc` / `internal/identityapi` with `client.Client`.
- The `compat_test.go` assertion (domain types ⇄ wire messages) moves with the conversion, into
  `client/wire`.

Exit: no app declares its own identity interface; `go doc go.ralva.dev/identity/client` shows the
whole surface a caller needs.

### Phase 3 — gRPC

`contracts` already generates the stubs (`identity/v1/*_grpc.pb.go`), so this is an adapter, not a
schema change.

- `client/grpc`: `grpc.NewClient` + the generated `IdentityServiceClient`, reusing `client/wire`.
- Same credentials, same local JWKS verification, same cache.
- Parameterise `ralvapass`'s conformance test over the transports, so both are proved against the
  real server (`TestIdentityClientAgainstTheRealService` today).

Exit: one conformance suite, two adapters, both green against `ralvapass`.

### Phase 4 — REST (needs a decision first)

The service's REST surface today is **management only** — `ralvapass/identity/rest/` holds
`application.go`, `oauth.go`, `pool.go`, `serviceaccount.go`. There is no public REST API for
sign-in, accounts or PATs, so a `client/rest` that mirrors the other two has nothing to talk to.

Two ways forward, and the choice is the owner's:

- **Narrow it**: `client/rest` is the management client (pools, applications, service accounts,
  OAuth), named for what it is. Cheap, useful, no new server surface.
- **Widen it**: expose the public API over REST in `ralvapass` (handlers or a gateway), then
  `client/rest` mirrors the other transports. Expensive: a new surface to design, secure and test.

Recommendation: narrow it now, widen it only if a caller needs REST that cannot use gRPC or Connect.

### Phase 5 — release

Order matters: the domain is unchanged, so tag `client`, `client/wire`, `client/connectrpc`,
`client/grpc`, `gin`, `otel` in dependency order, then bump the apps. `ralvapass` is a consumer of
the domain, not of these modules, and does not need to move for any of it.

## Risks

- **Eight modules in one repository is the same shape `lib` just proved**, but the release ordering
  is real: `client/wire` before any transport, `client` before `gin`.
- **`client/wire` is a public package by necessity.** Document it as internal to the product; a
  caller should never import it directly.
- **Two transports can drift.** The conformance suite is the guard, not the conversion code.
- **The apps' own ports are load-bearing today** (ralvafi's `identitysvc` has 20+ methods). Phase 2
  is a mechanical but wide change in five repositories.

## Out of scope

- The domain's shape, the `v3` major, the schema in `contracts`.
- `lib`'s modules; this plan only consumes them.
- The `pgx` hold: `identity/v3` still has to implement `BatchResults.Tx` before the estate can move
  past pgx 5.11 (`lib` backlog `4tw613`).
