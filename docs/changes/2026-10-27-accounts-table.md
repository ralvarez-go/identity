---
status: done
project: identity
date: 2026-10-27
related: [adr/0002-accounts-table-for-federated-sign-in.md, plans/2026-10-26-better-auth-adoption.md, backlog/identity.md]
---

# The accounts table and the sign-in-methods view

## Why

Federated sign-in needs a place to record "this user is this subject at that
provider". [ADR 0002](../adr/0002-accounts-table-for-federated-sign-in.md)
chose a separate table and kept password and TOTP on `users`, so the password
path and its rehash, reset and lockout logic stay untouched.

## What changed

- Migration 027 adds `accounts` to the core schema: `user_id` and `pool_id`
  foreign keys, a unique index on `(pool_id, provider, subject)` and an index
  on `user_id`. Provider tokens are only stored when a caller fills
  `sealed_tokens`; nothing seals them yet.
- `auth.Account` and `auth.AccountStore` (`SaveAccount`,
  `FindAccountBySubject`, `ListAccountsByUser`, `DeleteAccount`,
  `TouchAccountLastUsed`), with `ErrAccountNotFound` and
  `ErrAccountAlreadyLinked`. Every operation is scoped to the pool on the
  context.
- `auth/postgres` and `auth/memory` implement the port, and `auth/storetest`
  runs the same cases against both.
- `auth.SignInMethods` (password, passkey count, distinct providers) over
  `UserLookup`, `CredentialStore` and the optional account store, exposed by
  `identity.Service.SignInMethods`.
- `identity.Deps.Accounts` wires the account store into the view; `nil` keeps
  the view at password and passkeys. The same `*auth/postgres.Store` that
  fills `Store` also implements `auth.AccountStore`.

## Impact and migration

Additive. Every deployment gets one empty table; there is no backfill and no
change to existing queries. A consumer that does not enable federated sign-in
leaves `Deps.Accounts` nil. To read the view, fill it with the Postgres store
(or `auth/memory` in tests).

## Not included

The linking policy, the last-method guard, account cleanup on deletion (B2)
and the OAuth relying party (B1). The table is the foundation those build on;
no provider flow calls it yet.
