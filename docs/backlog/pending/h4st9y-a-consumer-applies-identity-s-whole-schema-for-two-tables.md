---
title: 'A consumer applies identity''s whole schema to get two tables'
priority: p2
section: identity
topics:
    - identity
---

Both consumers keep identity's schema in **their own** database, and not by accident:

- `audit_events`, through `auth/postgres` as the audit store: "the audit trail stays in this application's database; it records
  what happened on this application's routes, which the identity service cannot see" (`internal/bootstrap` in finance-platform
  and ralvagym).
- `users`, through `identitymirror`: the business tables reference `users(id)` as a foreign key, so the app mirrors the identity
  account locally with an `INSERT INTO users (...)`. Authentication, sessions, TOTP and PATs stay in identity-service.

The problem is the migration: `identitymigrate.Up` is all-or-nothing, so `cmd/server/serve.go` in finance-platform creates
`access_tokens`, `refresh_tokens`, `webauthn_credentials`, `applications`, the RBAC tables and the rest — none of which it uses —
and ralvagym's `healthcheck` reads `identitymigrate.Version` from its own database, so its readiness is tied to a schema it does
not own.

Options:

1. **Per-area migrations** in identity: a consumer applies only the audit area (and the minimal user mirror) and stops creating
   the rest. `audit_events` is a good candidate; the `users` table drags `user_pools` and every foreign key, so a "mirror" area
   would have to be designed, not extracted.
2. **The apps own the two tables**: copy the DDL into each app's own migration and stop calling `identitymigrate.Up`. It keeps the
   stores (`authpg.Store`, `identitymirror`) but makes the schema the app's, which is honest about who owns it.
3. **Leave it and document it**: cheapest, and the tables are harmless; the cost is that a consumer runs migrations it does not
   understand and that a library migration can break a consumer's startup.

Related: `xz2zy8` in finance-platform and `rsef01`/`v3ad0p` in ralvagym record the consumer side.
