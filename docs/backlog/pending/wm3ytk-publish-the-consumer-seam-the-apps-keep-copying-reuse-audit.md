---
title: '**Publish the consumer seam the apps keep copying** (reuse audit 2026-11-01).'
priority: p2
section: identity
topics:
    - identity
---

Three interfaces that belong here: `Port`, the narrow surface finance (`internal/identityport`, 142), repuestos (132) and ralvagym (`identityapi`, 225) each declare — their own docs say the method names are the library's; a read-only `Mirror` (finance 681, ralvagym 794, Jaccard 0.76) that copies identity rows into an app database; and an HTTP/Connect fake in `identitytest/fakehttp` (ralvagym `internal/identityfake`, 319: an OAuth2 token endpoint, the JWKS and the Connect procedures, signing real EdDSA tokens). Each has two or three consumers, so the second-consumer rule is satisfied. Where `Port` lives is `identityclient`'s decision (its backlog has the counter-row); do not declare two. Origin: [reuse audit](../../reviews/2026-11-01-reuse-audit.md)

**2026-12-17: the port is published, the other two are analysed.**

- `go.ralva.dev/identity/v3/client` now carries the reconciled surface: `Authenticator`,
  `Sessions`, `Passwords`, `SecondFactors`, `Passkeys`, `PATs`, `Users`, `Roles` and the
  `Service` union (the superset of ralvafi's 10 interfaces and ralvagym's 7). `golangci-lint` and
  the arch test are green. The apps keep their aliases until they import it.
- The mirror is next, but it needs one hook. Both copies override the same methods
  (`ValidateAccessToken`, `AuthenticatePAT`, `Login`, `CompleteTwoFA`, `GetUser`,
  `FindUserByEmail`, `CreateUser`, `GetUsersByIDs`, `AdminDeleteUser`, `FinishWebAuthnLoginFor`)
  and ralvafi also overrides `AuthenticateCaller`, which returns `identityconnect.Caller` from
  `ralvapass/client/connectrpc` - an app transport type the library cannot name. Design the
  library mirror with the shared overrides plus a hook (or a documented "wrap it again in the
  app") and keep `Store` app-supplied: the Postgres store writes the app's own users table.
- `identitytest/fakehttp` cannot live in this module: it implements the Connect handlers from
  `contracts/identity` and imports `connectrpc.com/connect`, which the framework rule forbids
  here. Its home inside identity is a nested module (as `gin/` and `otel/`), depending on this
  module and on `contracts/identity`; otherwise it stays in the apps.
- **2026-12-17: the mirror is published too.** `go.ralva.dev/identity/v3/mirror` decorates
  `client.Service` and overrides the shared methods (`ValidateAccessToken`, `AuthenticatePAT`,
  `Login`, `CompleteTwoFA`, `FinishWebAuthnLoginFor`, `GetUser`, `FindUserByEmail`, `CreateUser`,
  `AdminDeleteUser`), with `Store` app-supplied and `Unwrap` for the wrapped service. No hook:
  ralvafi's `AuthenticateCaller` (which returns the app's `identityconnect.Caller`) stays in a
  thin app wrapper around the library mirror. Lint and the arch test are green.
- What is left is `identitytest/fakehttp`: a nested module depending on this module and
  `contracts/identity`, as `gin/` and `otel/` already do.
- **2026-12-17: fakehttp is published; all three pieces exist.** `identitytest/fakehttp`
  (module `go.ralva.dev/identity/identitytest/fakehttp`) is the ralvagym fake made generic: the
  OAuth2 token endpoint, the JWKS and the Connect procedures, signing real EdDSA tokens. The
  application code and client id/secret are `Server` fields (defaults `test-app`/`sa_test`)
  instead of package constants, so a consumer wires its client from the running server. Three
  smoke tests pass (token endpoint, JWKS, gate/down). It is a nested module, so the identity CI
  matrix must add it; the parent arch test does not see it.
- Last step: the apps import the three and delete their copies.
