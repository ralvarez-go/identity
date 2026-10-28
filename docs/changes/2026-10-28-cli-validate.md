---
status: done
project: identity
date: 2026-10-28
related: [backlog/identity.md, changes/2026-10-28-migration-contract.md]
---

# `identity validate` checks a deployment from outside the service

## Why

A deployment finds out that its DSN is wrong, its schema is behind the binary or a key does not decode
when it starts serving, not when it deploys. `migrate status` and `keys generate` covered half of that;
the other half is a single command an init container or a CI job can run.

`ensure-admin` was the other half of the item. It needs a full `identity.Service` — ten required ports,
among them the mailer, WebAuthn and the issuer — which is a deployment's composition, not the
library's. The only consumer with that wiring keeps it in an `internal/` package for its own stores,
and copying it into `cmd/identity` would be a second bootstrap that has to be kept in step. The owner
chose to leave `ensure-admin` in the backlog until a shared bootstrap exists, so this change is the
`validate` half.

## What changed

`identity validate` runs every check it is given and prints one table; it exits non-zero if any of them
failed and names them:

- `database`: the DSN connects (`--dsn`/`IDENTITY_DSN`, as in `migrate`).
- `schema`: `migrate.Status` for the core schema and the `--slice name=dir` slices, failing when a
  migration the binary carries is still pending (the report lists the first three and a count).
- `jwt-key PATH`: the Ed25519 PKCS#8 PEM parses, and the key id it derives is printed so the operator
  can compare it with the published key.
- `secretbox-key`: the base64 AES key builds the TOTP `SecretBox`, which then seals and opens a probe.
- `pepper` and `ceremony-key`: the base64 keys meet `auth.MinSecretKeyBytes`.

Flags: `--keys-only` runs without a database (a DSN is then optional, and is an error without it
otherwise); with no key flag and no database the command refuses to report a green no-op.

## Not included

- Building a service to call `auth.Service.Validate`, which also checks the ceremony store, the step-up
  verifier and the impersonation TTL: those are values of the deployment's config, which this command
  has no source for. `identity.New` already validates the graph at startup.
- `ensure-admin`: blocked on the shared bootstrap; the root command's documentation says so.
