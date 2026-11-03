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

**What they really use is two tables**, measured 2026-11-03: `audit_events` (the only table the audit store's SQL touches:
`auth/postgres/queries/audit_events.sql`) and `users` (the only table `internal/identitymirror` touches, plus a `SELECT id ...
WHERE email` in the dev seed). No code in either app runs SQL against `roles`, `applications`, `user_pools`, `tenants` or the
token tables; authorization and sign-in go through identity-service. Everything else identity's migrations create is dead
weight, and some of it holds data from when the library was embedded:

| Deployed database | identity tables | rows in the dead ones |
|---|---:|---|
| finance-platform (homelab, port 40020) | 18 | `access_tokens` 49, `refresh_tokens` 49, `backup_codes` 10, `personal_access_tokens` 1, `webauthn_credentials` 1, `roles` 2, `user_roles` 1, `applications` 1, `user_pools` 1 |
| ralvagym (own compose, port 40040) | 14 | `access_tokens` 3, `refresh_tokens` 3, `personal_access_tokens` 2, `roles` 2, `user_roles` 1 |

**Both deployments still run a pre-v3 image**: neither `users` nor `audit_events` there has `pool_id`, which the v3 stores write.
So a consumer that stops running `identitymigrate.Up` has to create those two tables **in their v3 shape** (`pool_id uuid`
nullable on both), or the first v3 deploy fails on the store's INSERT. And the finance stack in `homelab/finance-platform/
compose.yml` has no backup service, so any deletion of the dead tables is a one-way step on that volume.

**Tried 2026-11-03 and reverted.** The dead tables were dropped in finance (dev and prod/homelab) and ralvagym, with a
`pg_dump` of each first. ralvagym's deployed image answered `500` on the next sign-in — `relation "auth_attempts" does not
exist` — and the string tables of the three deployed binaries show why: every one of them still links SQL against
`auth_attempts`, `access_tokens`, `roles`, `permissions`, `user_roles`, `applications`, `user_pools` and the rest. The images
predate v3 (`finance-platform` v1.13.0-rc.7 from 2026-10-26, `ralvagym` from 2026-10-12), so they still authenticate against
the local schema. All three databases were restored from the dumps and are byte-for-byte back (table counts, `users` and
`audit_events` rows unchanged); app readiness is green.

**Half done 2026-11-03.** The data was migrated into identity-service first: finance-platform's accounts, passkey and backup
codes were already there under the same user ids (only its `fpat_` token was missing, and it was copied), and ralvagym's single
account did not exist at all — it was created in identity-service with **the same user id**, in its pool
(`01a14a51-a691-76fe-afda-78ea147dc9cf`), with its application membership and its two tokens. Then each app got a migration that
drops the dead tables (`finance-platform` `041_drop_identity_schema`, `ralvagym` `009_drop_identity_schema`), listing identity's
whole schema minus `users`, `audit_events` and `identity_schema_version`.

- **finance-platform dev**: rebuilt on the identity-service build and the migration ran at start-up. 48 tables → 28; identity's
  left: `users`, `audit_events`, `identity_schema_version`. `/readyz` 200, sign-in answers through identity-service, and the
  audit trail keeps writing.
- **finance-platform production and ralvagym**: the migration ships with the next deploy. Their running images predate the
  change and still query the dropped tables, so the drop cannot run before them.

**So the order is: deploy the v3 image first, then drop.** Once the deployed binary is the one that only uses `users` and
`audit_events`, the drop is safe; doing it before hand breaks sign-in in production. The dumps are in
`/tmp/opencode/backups/` (`finance-dev`, `finance-prod`, `ralvagym`), which is temporary storage.

**Done 2026-11-03, option 2.** Each application now creates the two tables it uses and applies no identity migration at all:

- `finance-platform`: `db.EnsureLocalIdentityTables` runs before `db.Migrate` in the server, the seed and the test fixtures;
  `identitymigrate.Up` is gone from those three. `internal/identitymirror`'s tests (fresh container) and `db`'s migration tests
  pass.
- `ralvagym`: `migrations.EnsureLocalIdentityTables` runs first in `runMigrations`, before the gym migrations that reference
  `users`; `identitymigrate.Up` is gone from the bootstrap. `gym migrate` and `healthcheck` now report `gym_schema_version`
  instead of identity's version. Its migration test (fresh scratch database, up/down/up) passes.

The DDL is the v3 shape (`pool_id` nullable, so the audit store's INSERT keeps working; `status` as text with a CHECK, since
the mirror only writes `active` and `deleted`). `identity_schema_version` is left in place on the databases that have it: it is
inert, and deleting it would only matter if someone ran `identity migrate up` by hand. The deployed images predate this change,
so it ships with the next deploy.

Options, kept as the record of what was weighed:

1. **Per-area migrations** in identity: a consumer applies only the audit area (and the minimal user mirror) and stops creating
   the rest. `audit_events` is a good candidate; the `users` table drags `user_pools` and every foreign key, so a "mirror" area
   would have to be designed, not extracted.
2. **The apps own the two tables**: copy the DDL into each app's own migration and stop calling `identitymigrate.Up`. It keeps the
   stores (`authpg.Store`, `identitymirror`) but makes the schema the app's, which is honest about who owns it.
3. **Leave it and document it**: cheapest, and the tables are harmless; the cost is that a consumer runs migrations it does not
   understand and that a library migration can break a consumer's startup.

Related: `xz2zy8` in finance-platform and `rsef01`/`v3ad0p` in ralvagym record the consumer side.
