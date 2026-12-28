---
status: done
project: identity
date: 2026-10-10
related: [designs/2026-10-10-app-scoped-rbac-hybrid.md, designs/2026-10-10-identity-proto-module-sketch.md, designs/2026-06-19-identity-architecture-spec.md]
---

# Contract-first (archived) vs in-process (active): what to adopt (2026-10-10)

Status: **evaluation** — no code changes implied.

Context: `~/Dev/archived/libraries/` holds an earlier `ralvarezdev` platform: a
**contract-first, ConnectRPC, Buf-published microservice** design. This document
records what it did, why the active libraries diverged from it, and which
mechanisms are worth adopting versus leaving archived.

Related: [`2026-10-10-app-scoped-rbac-hybrid.md`](../designs/2026-10-10-app-scoped-rbac-hybrid.md)
and the identity spec's §10 ("The optional network phase").

---

## 1. What the archived platform is

- **One Buf proto module per service**, published to the Buf Schema Registry as
  `buf.build/ralvarez/ralvarezdev`:
  `proto-auth`, `proto-internal-auth`, `proto-user`, `proto-internal-user`,
  `proto-internal-mailer`, `proto-internal-file-storage` (plus `proto-social`,
  `proto-sync-chats`, `proto-movies`).
- **ConnectRPC**, not plain gRPC: `protoc-gen-connect-go` generates a handler
  that serves **gRPC, gRPC-Web and HTTP/JSON from one service**; `protoc-gen-es`
  generates a **TypeScript client** from the same proto.
- **Generated code is a first-class artifact**: `proto-auth/gen/go` has its own
  `go.mod`; `gen/ts` is an npm package (`@ralvarezdev/proto-auth-ts`).
- **Public vs internal split**: `AuthService` (public) versus
  `InternalAuthService` (`CreateUser`, `ValidateAccessToken`, `GetUserProfile`,
  role/permission upsert, `HasPermission`) — the service-to-service surface.
- **`Interceptions` map**, generated next to the proto: full method name →
  required token type (`nil` / access / refresh), enforced by `go-connect`.
- **`go-connect`** — Connect interceptors: JWT auth with automatic refresh,
  error handler, header/cookie injection, client IP, request validation.
- **`go-grpc-gateway`** — Gin HTTP/JSON → gRPC forwarding (JWT → outgoing
  metadata, gRPC status → HTTP response).
- **Implementation, schema and types split per service**: `connect-auth`,
  `grpc-auth`, `sql-auth`, `redis-auth-types`, `worker-internal-mailer`,
  `rabbitmq-internal-mailer-types`.

---

## 2. Why the active libraries diverged (and were right to)

The active design is a deliberate reaction to this platform:

- **Repo explosion.** One bounded context (auth) was spread across ~6
  repositories (proto + proto-go + connect impl + grpc impl + sql + redis
  types). Reuse became a topology problem.
- **Network-first.** Every capability sat behind RPC even with a single
  consumer.
- **Two implementations per service** (`connect-auth` *and* `grpc-auth`).
- **`go-connect` has no tests** and couples `go-flags`, `go-grpc`, `go-jwt`,
  `go-reflect`, `go-validator`.
- **The governing principle** now stated in the identity README/spec: *"code
  reuse is a packaging problem, not a topology problem"* — and *"do NOT build
  the network phase preemptively."*

Active shape today: `identity` is one cohesive, tested, in-process module;
`email` is a `Mailer` port with SMTP adapters; `grpckit` is plain gRPC; the
active libraries carry **no proto modules**.

---

## 3. Adopt: mechanisms, not topology

| Mechanism in the archive | Active gap | Adopt as |
|---|---|---|
| Proto as a **versioned artifact** with generated **Go and TS** clients | Active libs have no proto; the app hand-authors proto inside the app, Go-only | An `identity` proto module (public + internal) generating Go + TS; the library stays the in-process implementation |
| **Public vs internal service split** (`InternalAuthService.ValidateAccessToken` / `HasPermission`) | No internal identity API exists | The service-to-service contract the app-scoped RBAC / SSO work needs |
| **Procedure → token-type `Interceptions` map** | `grpckit` has one bearer verifier; no per-method token policy, no refresh | A declarative auth map in a `connectkit` (or extended `grpckit`) |
| **`go-connect` interceptor patterns** (auto refresh, error handler, header/cookie injection, validation) | `grpckit` has bearer/errormap/requestid only | Lift the missing patterns (refresh, validation interceptor) |
| **Multi-language codegen** (Go + TS from one proto) | Frontend types come from OpenAPI, not proto | Generate TS from the proto so frontend and backend share one contract |

---

## 4. Do better: ConnectRPC to unify REST + gRPC

The active stack runs **two parallel surfaces** — REST/OpenAPI *and* gRPC —
with hand-written proto↔domain converters (the app `grpcserver/convert*.go`).

Connect collapses that: **one service definition serves gRPC + gRPC-Web +
HTTP/JSON, and generates a typed TS client.** It would:

- remove the REST-vs-gRPC duplication (one handler, one contract);
- give the frontend proto-derived types instead of hand-maintained OpenAPI
  types;
- provide an external/browser-callable surface without a separate gateway.

This is the single highest-value mechanism in the archive and worth a serious
evaluation before committing to more hand-written gRPC.

---

## 5. Mailer: the async-service shape (only if needed)

The archive made mail a **worker**: `proto-internal-mailer` +
`worker-internal-mailer` + `rabbitmq-internal-mailer-types`. The active `email`
is an in-process SMTP port, and `identity` already runs `AsyncMail` in-process.
The archive's shape is the template **only if** mail must become a shared,
queue-backed service; otherwise the active approach is simpler and correct.

---

## 6. Do not resurrect

- **One context across many repos** (proto + proto-go + connect impl + grpc impl
  + sql + redis types).
- **Two transports implementing the same service.**
- **Network-first by default.**
- **`go-connect` as-is** — lift patterns, not the untested, heavily coupled code.

---

## 7. Recommendation and phasing

1. **Keep the active topology** (in-process modules; `identity` a library).
2. **Adopt the contract mechanism**: an `identity` proto module with public +
   internal services, generating Go and TS — see
   [`2026-10-10-identity-proto-module-sketch.md`](../designs/2026-10-10-identity-proto-module-sketch.md).
3. **Evaluate ConnectRPC** to replace the parallel REST + gRPC surfaces.
4. **Lift interceptor patterns** (procedure→token-type map, auto refresh,
   validation) into a `connectkit` or `grpckit`.
5. **Do not split repos per context or per transport.**

---

## 8. Open questions

1. ConnectRPC adoption: replace both surfaces, or add Connect as a third
   transport during a migration window?
2. Does the identity proto module live in the `identity` repo or as its own
   published module (recommend its own, library stays whole)?
3. Shared proto `common` module (pagination, timestamps, error detail) versus
   `google.type` / `googleapis`?
4. If mail becomes a service, is the archive's RabbitMQ worker the model, or an
   in-process queue with a single mailer worker?
