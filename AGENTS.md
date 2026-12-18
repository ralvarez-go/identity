# identity — agent guide

A reusable Go module owning a single bounded context: who a user is and how they prove it. User
accounts, authentication, sessions, TOTP/2FA, WebAuthn and RBAC. The gin adapter lives in
`identitygin`, the remote client in `identityclient`. Consumers (by `go.mod`): finance-platform,
ralvagym, repuestos-edge-insiders, identity-service and notifier-service, plus the two `-bus`
modules of finance and ralvagym.

## Commands

- `task check` (quality gate); `task quality` / `task prep` for the fuller release gates
- `task test:unit`, `task test:integration` (needs a database), `task test:coverage`
- `task lint`, `task lint:all`, `task lint:strict`, `task fmt`, `task vet`, `task staticcheck`,
  `task deps:check`, `task deps:graph`, `task deps:unused`
- `task sqlc:generate`, `task generate`, `task migrate:up|status|down`, `task tag VERSION=x.y.z`
- `task diagrams` (writes `docs/diagrams/*.mmd` into the markdown blocks that reference them), `task diagrams:check`, `task diagrams:render` (mermaid-cli; needs `npx` and Chrome)
- `task scan:deps` — osv-scanner over every lockfile, all ecosystems (advisory; needs network).

## Layout

Library, feature-first (go-architect 1.10.0, LAYOUTS.md row 1 and 3): the module root is the
public API and the use-case layer.

- `.` (`package identity`) — the use cases that sequence across slices (`identity.New`,
  `*identity.Service`, `identity.Config`); `doc.go` is the package overview
- `user/`, `auth/`, `pat/`, `org/`, `serviceaccount/`, `oauth/` — vertical slices: model, ports and use
  cases in the root package, adapters as sibling packages named for the technology (`auth/{postgres,
  memory,valkey,jwt,password,totp,webauthn,argon2id,hibp,denylist}`, `user/{postgres,memory}`, `pat/{postgres,memory}`,
  `org/{postgres,memory}`, `serviceaccount/postgres`; generated sqlc code under `db/`). A slice
  whose stores have a second adapter also ships a `storetest` conformance suite (`user/storetest`,
  `auth/storetest`, `pat/storetest`, `org/storetest`) that the Postgres and in-memory adapters
  both run.
- `scope/` — the pool and application a call acts in, carried on the context; not a slice
- `tokenhash/` — the stored digest of a bearer secret, imported by `auth`, `pat` and consumers
- `cmd/identity/` and `internal/cli/` — the cobra CLI (`migrate`, `keys generate|rotate`, `validate`,
  `crypto reseal|preflight`, `service-accounts`, `audit`; the bootstrap `EnsureRootAdmin` is the deployment's start-up, not a
  command — ADR 0010); `migrate/` and `migrations/` — goose migrations; `sqlc.yaml` + `generate.go` for generated code;
  `cmd/gen` is the generator; `internal/testhelper` is test-only
- `identitytest/` — test support: `NewTestService`, `CreateUser` and `LoginAs` over the in-memory
  adapters, so a consumer's tests need no database. Production packages must not import it
  (`internal/archtest`)
- `internal/archtest` — the import-direction gate (slices do not import each other, a slice root
  imports no adapter or driver, adapters stay in their own slice, `tokenhash` is a leaf, the
  root imports no adapter, only tests import `identitytest`); known exceptions are recorded and
  may only shrink
- `docs/diagrams/` — the Mermaid sources; a markdown block `<!-- diagram: docs/diagrams/<name>.mmd -->` is
  kept in sync by `task diagrams`, and `task diagrams:check` (part of `task check`) fails when a
  block drifts or a source is not referenced

## Core principles

1. **Code reuse is a packaging problem, not a topology problem.** Shared module, not microservices.
2. **Ports and adapters (hexagonal).** Each domain exposes narrow Go interfaces; infrastructure lives
   in adapter subpackages that implement them. The domain depends on nothing concrete.
3. **Vertical slices.** Each domain (`user`, `auth`) is self-contained; extracting it to its own repo
   is a folder move, not a refactor.
4. **The domain imports no infrastructure.** Domain `.go` files import no driver, no crypto library,
   no generated proto code. Dependency direction is always `adapter → domain`.

## House rules

- Additive changes only; run `git diff <prev-tag>` and check the public API before tagging. Tags are
  cut with `task tag VERSION=x.y.z`.
- Extend a kit only when a second consumer imports it.
- Schema changes are forward-only goose migrations, regenerated through sqlc.

## Reference

- `README.md` and `CHANGELOG.md`

## Documentación
- Structure and conventions: `docs/README.md`
- Architecture decisions: `docs/adr/` — read before structural changes; never edit the body of an accepted ADR
- Pending work: `docs/backlog/pending/` (one file per item); loose ideas go to `docs/ideas/`
- New docs start from `docs/templates/` and carry frontmatter
- On a relevant change: update `CHANGELOG.md` and, if warranted, add `docs/changes/`
