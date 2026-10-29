---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-28-row-level-security.md, designs/2026-10-28-tenant-isolation-threat-model.md]
---

# `users.email` and `pending_email` are `text`, kept lower case by a trigger

## Why

Measuring [row-level security](2026-10-28-row-level-security.md) showed the lookup by email 140 times slower with the
policies on: `citext_eq` is not `LEAKPROOF`, so Postgres would not use the index for `email = $1` once a policy applied.
Every entry point already stores the address canonical (trimmed, NFC, punycode, lower case), so `citext`'s case folding
added nothing for new writes.

## What changed

- **Migration 032:** lower-cases the stored `email` and `pending_email`, then `ALTER COLUMN ... TYPE text`. It cannot
  collide: the unique index on `(pool_id, email)` already refused two live rows that differed only by case, and deleted
  rows hold `''` or a placeholder. Rolling back restores `citext`.
- **Migration 033:** a `BEFORE INSERT OR UPDATE OF email, pending_email` trigger lower-cases both columns, so a writer
  that does not canonicalize cannot create `Ana@x.io` beside `ana@x.io`: the unique index still refuses the duplicate
  with the same unique violation `citext` gave. It is a trigger and not a `CHECK` because three consumers insert
  addresses as they receive them (`identitymirror` in ralvagym and its bus, and the identity-service `importer`); a
  `CHECK` would have turned their inserts into errors.
- The user store lower-cases the address in `FindByEmail`. `sqlc.yaml`: `032` joins the `user` and `auth` lists and the
  `citext` overrides are gone; the generated code did not change (the type was already mapped to `string`).
- The extension stays installed (migration 007 still creates it, and a consumer may use it elsewhere).

## Compatibility

Behaviour that changed: a plain SQL `WHERE email = 'Ana@X.io'` no longer matches; pass the address in lower case. The
library's own entry points were not affected. Consumers found by reading their code (not tested):

- `ralvagym` and `ralvagym-bus` `identitymirror`: inserts `a.Email` as received; the trigger lower-cases it. Its
  soft-delete placeholder is lower case.
- `identity-service` `importer`: matches `email = $2` as a natural key. An address with capitals in the source no
  longer matches an existing row, so a duplicate would surface as a unique violation on insert instead of a skipped row.
  Lower-case the key in the importer.
- `finance-platform` `devseed`: `ownerIDByEmail` compares an address passed by the operator; pass it in lower case.

## Tests

`TestEmailToText_LowercasesLegacyRowsAndKeepsTheColumnLowerCase` (legacy rows at 031, upgrade, type, trigger, duplicate
by case); the whole suite; the measurement in `migrations/rls` (55 µs with the policies on).

## Not done

`SearchByEmail` (an `ILIKE`) was not re-examined under the policies.
