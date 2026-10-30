---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, plans/2026-10-29-multi-pool-hardening.md]
---

# L0-10, first piece: the pool-prefixed client id

## What changed

- `serviceaccount.Create` builds the client id from the pool on the context: `<pool id>.<random>` (`FormatClientID`). The pool id is the
  canonical lower-case UUID; the random part is hex as before. An account cannot be created with an id naming another pool.
- `serviceaccount.ParseClientID(id) (poolID, ok)` and `IsLegacyClientID(id)`. A dotted id that is not `<uuid>.<hex>` is malformed, not legacy.
- `Authenticate` looks an id up only in the pool on the context: a prefix naming another pool, a malformed prefix, or a legacy id while
  `WithLegacyClientIDs(false)` is set are `ErrInvalidCredentials` and burn the same constant-time comparison as a wrong secret. The new
  option defaults to allowing legacy ids, so a single-pool instance is unchanged.
- `ClientIDPrefix` ("sa_") stays, documented as the legacy form.

## Not yet (rest of L0-10)

`ServiceToken` and `AuthenticateCaller` in `identity`, `RevokeAllForApplication`, `RotateSecret(id, keepPrevious)`, the `Resolver` port, rate limits and
audit, and the legacy migration (`legacy_client_id`, `legacy_until`, the `identity service-accounts prefix` command). Rotation overlap and the
legacy columns need a numbered migration (043), which waits for the owner's go-ahead.

## Verified

`go test ./serviceaccount/`, `go test -p 1 ./serviceaccount/...`, `task check`.
