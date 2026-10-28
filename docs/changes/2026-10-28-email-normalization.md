---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-28-password-recheck.md, backlog/identity.md]
---

# The stored email is normalized once

## Why

`citext` made the comparison case-insensitive but not the stored value: the row kept whatever the caller
sent, so `Ana.Perez@Example.COM` and `ana.perez@example.com` were one account whose email claim, mail
and admin screen showed different strings, and a stray leading or trailing space was rejected as a
malformed address instead of trimmed. The open decision was how far to normalize.

## What changed

`user.NewEmail` now trims the surrounding whitespace, composes the string to Unicode NFC and lower-cases
it before the format check, so every write stores one form and `Email.String()` — which reaches the
JWT claims, the mails and the API — returns it. The format regex still accepts ASCII only, so NFC is a
no-op today and is there for the day that widens.

Provider-specific rewriting is deliberately **not** done: collapsing Gmail's dots or dropping
`+tags` would merge addresses that some domains keep distinct, and nothing would stop a user from
claiming another's mail. `citext` still matches the rows written before this change, so no migration is
needed.

## Not included

- A backfill of the existing rows: they keep their spelling and compare the same; the next write of
  each row normalizes it.
- Unicode addresses (IDN): the format check refuses them, before and after this change.
