---
adr: 10
status: accepted
date: 2026-10-30
project: global
---

# Implementing the tenant layer: the root's identity, the bootstrap, and measuring before constraining

## Context

[ADR 0009](0009-tenants-above-pools.md) fixed the model (a mandatory tenant above the pool, two pools and a console per
tenant, the seeded root tenant with `system:*` permissions, quotas counted in the creating transaction, the `org` package).
Implementing it (migrations 048-052, `org`, the matrix) forced six decisions the ADR left open, and one of its options was
rejected on the way. None of them contradicts a decision of 0009, so this ADR records them next to it instead of editing an
accepted body; the parts it narrows are named below.

## Options considered

- **The root rows get a new fixed id** (a well-known pool id and application id, like `RootTenantID`). Simple to look up, but
  it adds two more identities a deployment must not mint, and it cannot adopt the pool and root application that
  identity service's `EnsureSystem` already created.
- **The root rows are identified by their derived code, adopting what exists (chosen).** No new fixed id, and a deployment
  migrated from `EnsureSystem` is adopted instead of duplicated.
- **`identity ensure-admin` builds a full `identity.Service` in the CLI.** `New` requires ten ports, six of which
  (pre-auth store, issuer, limiter, TOTP, WebAuthn, mailer) mean nothing to a bootstrap — `EnsureAdmin` touches only the
  user store, the auth store, the permission cache and the hasher — so they would be stubs, and `New`'s fail-closed
  contract would be bypassed by the very binary that uses it.
- **The bootstrap is a library call the deployment makes at start-up (chosen).** One implementation, no stubbed ports,
  and each consumer already has the graph.
- **Stored counters (`pool_count`, `application_count`) maintained by a trigger (c-bis, rejected).** A cheap read for a
  listing, but a second source of truth to reconcile with every insert, soft delete and backfill, against a count of live
  rows under the tenant row lock that is exact and already exists.
- **A `CHECK` on `user_pools.code` and `applications.code` in the same migration as the tenant guards (deferred).** It
  fails the migration on real data that predates the Go validation, and a deleted application's tombstone is not the same
  shape as a live code.

## Decision

1. **The root tenant's rows are identified by derived code.** `org.RootCode` is `root`; its pool is `root-admin`
   (`TenantAdminPoolCode`) and its console application is `root-console` (`TenantConsoleCode`). `EnsureRoot` adopts what
   the root tenant already holds — the pool it names, then a live root application — and seeds the rest, so a migrated
   `EnsureSystem` is adopted. The process that loses a creation race adopts the winner's row, and a seeded code held by a
   row of another tenant is `org.ErrRootCodeConflict` instead of a shared code.

2. **A tenant code is 1-55 characters** of `a-z`, `0-9` and `-`, with no leading or trailing `-` (`org.ErrInvalidTenantCode`,
   which is also an `ErrInvalidCode`), so that every derived code — `-admin`, `-default`, `-console` — fits the 63-character
   shape of a pool or application code. Migration 052 enforces it with `tenants_code_shape`; the Go side checks it before
   any write.

3. **The bootstrap is `identity.Service.EnsureRootAdmin`, and the deployment calls it.** It runs `EnsureRoot` and then
   `EnsureAdmin` on the root tenant, pool and application, so the first operator is born where the operators live. There is
   no `identity ensure-admin` command: the CLI composes no service, and building one there would mean six stubbed ports.
   This replaces the step 0009's sequence named as "`EnsureRoot` and `ensure-admin`".

4. **The root tenant cannot be suspended, only resumed.** `SuspendTenant` answers `ErrRootTenantProtected`; `ResumeTenant`
   stays allowed, so a root pool closed some other way (a direct `SuspendPool`) can be reopened. The root pool is where the
   operators sign in: suspending it locks out the only party that could lift the suspension.

5. **No stored counters.** The quotas stay a count of live rows under the tenant row lock (0009, decision 9), with the
   migration 050 triggers as the backstop for a writer that bypasses the service. Migration 053 stays free.

6. **A new constraint on data the deployment already holds waits for a read-only audit.** `tenants.code` got its `CHECK`
   in 052 because the migration seeds every row; `user_pools.code` and `applications.code` did not, so
   `migrate/audit/code_shape.sql` lists the rows that break the shape (a deleted application's `:<id>` tombstone stripped
   first) and the `CHECK` follows only when a real deployment comes back empty. Likewise the question of whether the
   DefaultTenant's ceiling must be raised to `GREATEST(max_pools, live pools)` is answered by
   `migrate/audit/tenant_quota.sql`, not guessed: the audit lists every live tenant that already passes its ceiling.

This ADR narrows, without editing, [ADR 0009](0009-tenants-above-pools.md): decision 4 (the seeded root tenant) gains the
codes and the adoption rule of decision 1 here; decision 9 (quotas counted under the lock) is confirmed against the
stored-counter alternative; and a new constraint on existing data is conditioned on an audit (decision 6 here).

## Consequences

- **Easier:** the root is reproducible from its codes alone, a `EnsureSystem` deployment upgrades in place, and the operator
  bootstrap has one implementation instead of one per consumer. A tenant code that would not survive derivation is refused
  before it reaches the database. The two audits turn "we think the data is clean" into a check the owner runs.
- **Harder:** the deployment must call `EnsureRootAdmin` at start-up (or from its own command); a deployment that expects an
  `identity ensure-admin` command has to build one around the library. The 55-character ceiling on tenant codes is a rule
  nobody can raise without changing the derived suffixes.
- **Revisit:** whether a `CHECK` on the pool and application codes is worth it once both audits come back empty on real
  deployments; whether the DefaultTenant's ceiling needs the 053 backfill or `SetTenantQuotas` is enough; and whether the
  bootstrap deserves a command once the CLI composes a service for another reason.
