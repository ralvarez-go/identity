---
status: done
project: identity
date: 2026-10-29
related: [designs/2026-10-29-multi-pool-hardening.md, plans/2026-10-29-multi-pool-hardening.md, changes/2026-10-29-multi-pool-phase-1-residuals.md]
---

# L0-9: the auth store filters by pool in Go, not only with RLS

## Why

The `auth` store reads and writes were the last place where the pool boundary depended on
row-level security. RLS is opt-in (`WithRowLevelSecurity`), the policies were only
`ENABLE`d, and a role that owns the tables or has `BYPASSRLS` sees every pool. F7 in the
design is exactly this: `FindRefreshTokenByHash`, `ListSessionsByUser`,
`GetPermissionsForUser` and the role, permission, credential, account and backup-code
queries filtered by application or user id, not by `pool_id`. L0-9 makes the Go/SQL filter
the guarantee; RLS stays as defense in depth.

## What changed

- **Postgres.** Every pool-scoped `auth` query now carries `pool_id = $pool` (or the
  parent's `pool_id`), including roles, permissions, `user_roles`, `role_permissions`,
  credentials, backup codes, accounts' `TouchAccountLastUsed`, access and refresh token
  revocation, one-time-token consumption and revocation, trusted-device touch and revoke,
  and the save/rotate paths (the user must belong to the context pool). The RBAC queries
  filter the role's or permission's own pool; `GetPermissionsForUser` filters the granting
  role's pool. `CreateRole`/`CreatePermission` derive the pool from the application only
  when the application belongs to the context pool.
- **Memory.** Roles, permissions and credentials carry a `poolID`; backup codes are keyed
  by `(userID, pool)`. The reads, writes, RBAC joins, credential list/update/delete,
  backup-code find/mark/delete/count, account touch, token revocation, OTT consumption and
  trusted-device touch/revoke all filter it. The memory adapter still cannot model the
  composite foreign key that pins a `user_roles` row to a user of the role's pool; that
  remains a database constraint, documented in the package.
- **Conformance.** `auth/storetest.Harness` gained `NewApplicationInPool` and the suite runs
  an `OtherPoolIsolation` case that creates a role, a permission, a credential, a backup
  code, an access token, a refresh token and an OTT in pool A, then tries to read, list,
  revoke, mark, touch or delete each from pool B. The trusted-device suite gained the same
  case (`RunTrustedDevicesPoolIsolation`). Memory and Postgres both run them.
- **The matrix.** “auth store method called under pool B with a pool A id, with RLS off”
  moved out of `MatrixPhaseOne` and into `RunAttackMatrix` as
  `rowAuthStorePoolIsolation`: a role, a permission and a credential created in P/X are not
  found from Q/Z, with the RLS setting on and off.
- **Platform queries stay unscoped.** `PruneTokens` (retention) and `auth_attempts` (the
  service key already includes the pool) keep their current behavior: the first runs under
  the platform role, the second is keyed by a pool-scoped string.

## Compatibility

- Single-pool deployments keep working: a call without a pool uses the default pool when the
  store does not require one, and every row of the default pool matches. `WithRequiredPool`
  still refuses a missing pool.
- A write that names a user of another pool is now a no-op or an insert with no row instead
  of a cross-pool write. The service always scopes the request, so this only affects a
  caller that skipped `scope.WithPool`.
- No migration: every column already existed.

## Verification

- `go test -p 1 ./... -count=1`
- `go test -race -count=1 -run Integration ./...`
- `task check`: every step passes except `govulncheck`, which still reports only the Go
  1.27.1 standard-library advisories fixed in 1.27.2.
- `python3 -I .claude/skills/docs-architect/scripts/docs_lint.py docs`.

## Still open in phase 2

- L0-14 (the `ApplicationSource` + S1 static builder for the host map, no database read in `identitygin`) and L0-15
  (`identity validate --multi-pool`/`--mapping`, `FORCE ROW LEVEL SECURITY` and the role
  checks).
