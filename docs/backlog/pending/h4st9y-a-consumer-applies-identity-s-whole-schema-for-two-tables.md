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

**Measured 2026-11-03** (table counts against the dev databases; identity-service's own database has 29 tables, 24 of them
the library's and 5 its own — `signing_keys`, `service_audit_events`, `app_audit_events`, `application_delivery_settings`,
`identity_service_schema_version`):

| Database | Library tables | State |
|---|---:|---|
| identity-service | 24 + 5 | complete, as it should be |
| finance-platform | 24 | the **complete library schema**, recreated on every `serve` |
| ralvagym | 14 | a **stale v2 copy**: its `users` has no `pool_id` (v2 shape), and nothing updates it — `Up` never runs, only `Version` in `healthcheck` |

So "a consumer has identity's schema" is true in two different ways: finance keeps a current copy of all of it, and ralvagym
keeps a two-majors-old fragment of it, which is worse than either extreme — its `healthcheck` reports the version of a schema
nobody maintains.

Options:

1. **Per-area migrations** in identity: a consumer applies only the audit area (and the minimal user mirror) and stops creating
   the rest. `audit_events` is a good candidate; the `users` table drags `user_pools` and every foreign key, so a "mirror" area
   would have to be designed, not extracted.
2. **The apps own the two tables**: copy the DDL into each app's own migration and stop calling `identitymigrate.Up`. It keeps the
   stores (`authpg.Store`, `identitymirror`) but makes the schema the app's, which is honest about who owns it.
3. **Leave it and document it**: cheapest, and the tables are harmless; the cost is that a consumer runs migrations it does not
   understand and that a library migration can break a consumer's startup.

Related: `xz2zy8` in finance-platform and `rsef01`/`v3ad0p` in ralvagym record the consumer side.
