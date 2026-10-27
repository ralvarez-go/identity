---
status: draft
project: identity
date: 2026-10-26
related: [reviews/2026-10-26-better-auth-comparison.md, adr/0001-feature-modules-own-slice-ports-and-migrations.md, adr/0003-shared-outbox-kit.md, plans/2026-10-26-better-auth-adoption.md]
---

# Identity as a framework: modules, hooks, endpoints defined once

Better Auth's value is less its feature list than its shape: a feature is added without
editing the core. `identity` had the opposite until 2026-10-27. Adding a sign-in method meant
editing the root `Service` (about 70 methods), its 18-argument `New`, and `identitygin`'s
hand-written handlers. `New` now takes `Deps` and options, which is the seam hooks will register
through; the hand-written handlers remain. No commitment here; this records what a Go version of that shape could be, so the
decision can be made after the foundations land.

## What Better Auth does

Checked against its docs (1.7.x):

- A server plugin is an object with an `id`, `endpoints`, a `schema` (tables and indexes
  merged into the core schema), `hooks` (`before` and `after`, each a `matcher` plus a
  `handler` that can change the context or the response), and `rateLimit` rules matched by
  path.
- `databaseHooks` run on user, session and account create, update and delete. A `before` hook
  can abort or rewrite the data; an `after` hook runs once the transaction commits and is
  skipped on rollback.
- Each endpoint is defined once and mounted on any framework; the client is typed from the
  server definition.
- `generate` emits an ORM schema or SQL; `migrate` diffs and applies it (built-in Kysely
  adapter only).

From memory, not checked: an `init` step and an `onRequest` interceptor on the plugin object.

## What it would mean here

1. **Module contract, as a convention first.** A module has a name, its ports, its use cases,
   its migrations ([ADR 0001](../adr/0001-feature-modules-own-slice-ports-and-migrations.md)),
   its hooks and its rate-limit rules, and registers with `identity.New(deps,
   identity.With(m))`. No registration API until a second module exists to prove its shape.
2. **Typed hooks, not path matchers.** Go has no runtime path strings in a library call, so
   hooks attach to named use cases (`BeforeRegister`, `AfterLogin`). Before-hooks may veto or
   rewrite input; after-hooks run post-commit and publish through the outbox
   ([ADR 0003](../adr/0003-shared-outbox-kit.md)).
3. **Endpoints defined once.** Describe the HTTP/RPC surface in `contracts` (proto and
   OpenAPI, ConnectRPC as the 2026-10-10 review suggests) and generate the gin, Connect and
   gRPC adapters, instead of writing each by hand in `identitygin` and `identityclient`. A
   module contributes its own service definition.
4. **Heavy modules as Go submodules**, decided per module, so a consumer that skips WebAuthn
   or OAuth does not take their dependencies (ADR 0001, option C).
5. **Boundary check.** `internal/archtest` gains the rule that a module imports core only.

## What not to copy

Runtime registration by path strings; the schema defined in code (SQL stays the source of
truth, through goose and sqlc); a generic CRUD database adapter; stateless cookie sessions.

## Open questions

- Do hooks plus the options constructor (plan items A3 and A4) already deliver most of this?
  A4 landed on 2026-10-27; with A3a still to come, the question stays open. Decide after hooks
  land.
- Can endpoint generation avoid breaking `identityclient`'s current contract, or is it a
  major version?
- Does the module contract live in the root package or in its own kit, and is it shared with
  the notifier's channels (see the [kit strategy](2026-10-26-kit-strategy.md))?
- How are rate-limit rules from a module enforced when the HTTP layer lives in another module
  (`identitygin`, `ginkit`, `ratelimit`)?
