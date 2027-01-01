---
title: Address Go review 2026-12-31 findings
priority: p2
section: identity
topics:
    - go-review-2026-12-31
---
## Context
Portfolio Go review 2026-12-31: 93443 non-generated Go LOC across 3 module(s). Use go.ralva.dev/* personal libraries. Keep go-architect conventions; keep this task scoped.

## Findings
- [ ] Add typed string enums + String(): `events.go` `Event*` -> `EventType`; `oauth/model.go` `Scope*`, `ErrorCode*`, `Path*`, `Grant*`, `CodeChallenge*`, `ResponseType*`, `AuthMethod*`. (Deferred: breaking public API change; repo house rule is additive changes only.)
- [x] Replace local `isUniqueViolation` (`invitation/postgres/store.go:77`) with `lib/db/postgres` helper. (Replaced with `postgres.IsUniqueViolation`; dropped unused `pgconn` import.)
- [ ] High package-var count (224), 10 long functions, 74 ignored calls, 13 map[string]any sites; review globals/bootstrap and split large funcs. (Deferred: broad refactor beyond safe cleanup.)
- [x] Consolidate per-package generic helpers (`clamp`, `isUniqueViolation`) into shared family helpers/lib/stdlib (builtin min/max, slices/maps). (`isUniqueViolation` uses `lib/db/postgres.IsUniqueViolation`; single `org/service.go` `clamp` simplified with builtin `min`.)
- [x] Replace `sort.Slice*` (1 calls) with `slices.SortFunc`/`SortStableFunc`. (Replaced all 3 `sort.Slice` calls in `org/service_test.go`, `flows_test.go`, and `scripts/check-no-anonymous-interfaces/main.go` with `slices.SortFunc` + `cmp.Compare`.)
- [ ] Review 75 ignored `_ = call()` sites (some are intentional Close discards; verify error paths). (Deferred: full audit out of scope for safe cleanup.)
- [ ] Replace `map[string]any` (13 sites) with typed structs at boundaries where shape is known. (Deferred: audit detail maps are exported contracts on `auth.AuditEvent.Detail` and `org.PoolAuditor.AuditPool`.)
- [ ] Review 231 package-level `var`s for constants/singletons/constructor injection (remove mutable globals where possible). (Deferred: full audit out of scope for safe cleanup.)
- [ ] Split/review functions >80 lines (11 total; top: `invitation/storetest/storetest.go:33` Run (196L), `identitytest/identitytest.go:259` NewTestService (133L), `org/postgres/approvals_apply.go:21` ApplyApproval (111L)). (Deferred: structural split out of scope.)
- [ ] Replace `init()` setup with explicit constructors: `auth/jwt/scheme_mldsa.go:37`. (Kept intentionally: `github.com/golang-jwt/jwt/v5` resolves signing methods only from its global registry; documented with `//nolint:gochecknoinits`.)
- [ ] Pilot `encoding/json/v2`/`jsontext` on hot paths (currently 39 legacy import sites, 0 v2). (Deferred: separate pilot task.)
- [ ] Extract repeated string literals to constants/typed keys: `Cache-Control`x12, `no-store`x11, `alg`x9, `pool`x7, `hash-`x6. (Deferred: spans separate `gin/` module and test fixtures; extracted local literals in `internal/cli/validate.go`, `auth/memory/permcache.go`, `identitytest/matrix.go`, `pat/storetest/storetest.go`.)
- [ ] Normalize large numeric literals with `_`/named constants/time constants (e.g. `60_000`); use `0b` for bitmasks where meaningful. (No bare 5+-digit numeric literals found in non-test, non-`db/` Go code; only argon2id hash string in `user/storetest/storetest.go`.)

## Resolution
Applied safe, non-breaking Go review and style cleanups:
- Removed all remaining one-line function bodies (`auth/totp/totp.go`, `internal/deploycheck/{multipool,pgcatalog}.go`, `invitation/{memory,postgres}/store.go`, `org/postgres/store.go`, `pat/{memory,postgres}/store.go`, `serviceaccount/{memory,postgres}/store.go`, `serviceaccount/service.go`); all three `check:style` guards pass.
- Named inline anonymous structs in `deps.go`, `auth/jwt/keys.go`, `identitytest/passkey.go`, and `{auth,org,pat,serviceaccount,user}/storetest/storetest.go`.
- Hoisted local constants in `auth/memory/permcache.go`, `identitytest/matrix.go`, `internal/cli/validate.go`, and `pat/storetest/storetest.go`.
- Replaced `invitation/postgres/store.go`'s local `isUniqueViolation` with `postgres.IsUniqueViolation`, simplified `org/service.go`'s `clamp` with builtin `min`, and replaced all 3 `sort.Slice` calls with `slices.SortFunc` + `cmp.Compare`.
