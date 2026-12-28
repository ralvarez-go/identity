---
status: done
project: identity
date: 2026-07-01
related: []
---

# Code Review Checklist — Cross-Project Feedback Applicability (2026-06-30)

Source: a code review/refactor checklist written against
another service in the family. This document re-checks each point against the
current `identity` codebase (this repo) and records what applies, what
doesn't, and why. No code has been changed — this is findings only.

Verified by reading: `auth/*.go`, `user/*.go`, `app/*.go`, `cmd/gen/main.go`,
`migrate/migrate.go`, plus repo-wide greps for permission bits, MIME strings,
inline anonymous types, and `Req`/`Res`/`Resp` naming.

---

## 1. CLI Architecture & Concurrency

**N/A — different shape of program.**

This repo has a single `main.go` (`cmd/gen/main.go`), a one-shot build-time
tool (extracts goose `Up` sections, runs `sqlc generate`, exits). It takes no
flags and isn't a long-running process, so:

- **Cobra migration**: not applicable. There's no multi-flag, multi-subcommand
  CLI here to standardize. If a real CLI surface is added later (e.g. an
  `identity` admin tool with subcommands), Cobra is reasonable to adopt then.
- **Signal-aware contexts**: not applicable today. The only `context.Background()`
  in the repo is `cmd/gen/main.go:79`, used for a single `sqlc generate`
  subprocess call that exits in seconds — graceful-shutdown signal handling
  doesn't add value here. Worth revisiting only if this repo grows a daemon
  entrypoint (it currently doesn't; it's consumed as a library by `app.App`).

---

## 2. File Layout & Declaration Order

**Applies, with one real instance found.**

Most hand-written files already follow const → var → type → func ordering
cleanly (e.g. `auth/rbac.go`, `user/user.go` mostly, `app/constants.go`). One
real violation:

- `app/service.go` (lines 23–71): `type Config struct` → `func (c *Config)
  setDefaults()` → `type App struct` → `func New(...)`. The `setDefaults`
  method is sandwiched between the two type declarations. Move both types
  above both functions to match the prescribed order.

Minor/debatable (not necessarily worth changing, flagged for awareness):

- `user/user.go`: `var emailRE` (line 80) sits between `type Email struct`
  and `func NewEmail`, and `UserStatus.String()`/`canTransitionTo()` methods
  appear before `type Email` is declared. This is the common Go idiom of
  keeping a validation regex next to the constructor that uses it rather than
  hoisting all vars to the top of the file. Given the original review's rule
  is strict ("var grouped, above all types"), this technically violates it,
  but rewriting would scatter the regex away from `NewEmail` and reduce
  readability. Recommend leaving as-is unless you want to enforce the rule
  uniformly.
- `auth/auth.go`: `ErrPasswordTooShort` (a function, line 43) sits between the
  sentinel-error `var (...)` block and the type declarations. Same
  proximity-over-strict-ordering tradeoff as above.

GoDoc-placement sub-point ("comment directly above the specific
const/var it documents, not a block comment above several"):

- `app/constants.go` lines 34–40: only `EmailVerifySubject` (line 34) has its
  own comment. `EmailVerifyBody`, `EmailChangeSubject`, `EmailChangeBody`,
  `PasswordResetSubject`, `PasswordResetBody` are undocumented siblings in the
  same block. Add one comment line per constant, consistent with the rest of
  the file (lines 9–32 already do this correctly).

No SQL-generated or OpenAPI-generated files in this repo were flagged — the
`sqlc`-generated files under `*/postgres/db/` were excluded from this audit
the same way the original review excluded OpenAPI-generated files.

---

## 3. Type Safety & Code Quality Standards

**Mostly clean — no action items found.**

- **Inline/anonymous types**: none found. Grepped for `interface{...}` and
  `struct{...}` across all `.go` files; the only matches were sqlc-generated
  files and legitimate empty structs (`type DefaultEmailComposer struct{}`,
  `type Adapter struct{}` in `auth/totp/totp.go`), not anonymous inline types.
- **`Req`/`Res`/`Resp` abbreviations**: none found anywhere in the codebase.
- **GoDoc coverage**: spot-checked every hand-written file in `app/`, `auth/`,
  `auth/jwt`, `auth/totp`, `auth/password`, `auth/cache`, `migrate`,
  `internal/acl` — all exported types/funcs/methods have doc comments. No
  action needed.
- **One-line dense function bodies**: the only one-liners found
  (`UserStatus.String()`, `Email.String()`, `Email.IsZero()` in `user/user.go`)
  are trivial single-expression getters, which is idiomatic Go, not the
  "dense multi-statement crammed onto one line" problem the original review
  flagged. No action needed.

---

## 4. Constant Extraction & Magic Value Elimination

**Already addressed in a prior pass — only a minor inconsistency left.**

The commit history shows this was already swept (`14e8fed refactor: extract
all magic numbers and hardcoded strings into semantic package constants`).
Confirmed: page sizes, TTLs, role codes, email subjects/bodies are all named
constants in `app/constants.go`.

One small leftover inconsistency:

- `app/email.go` (`LinkEmailComposer.VerifyEmail/PasswordReset/EmailChange`,
  lines 62–77): the `action` strings passed to `build()` — `"Confirm your
  email address"`, `"Reset your password"`, `"Confirm your new email
  address"` — are inline literals, while the parallel `Subject` values for
  the same flows are already named constants (`EmailVerifySubject`, etc.) in
  `app/constants.go`. Consider promoting these three action strings to
  constants alongside the subjects, for consistency (low priority — they're
  UI copy embedded in a default composer, not magic numbers).

- **MIME types**: none found in the codebase (no raw MIME string literals to
  extract).
- **Duplicate enums**: none found. `auth.RoleCode`/`RoleCodeAdmin`/
  `RoleCodeMember` are defined once in `auth/rbac.go`; `app/constants.go`
  references them via `auth.RoleCodeAdmin`/`auth.RoleCodeMember` rather than
  redefining the strings, which is correct.
- **File permission bits**: only one occurrence in the entire repo
  (`schemaFilePermission = 0o644` in `cmd/gen/main.go:39`). No duplication to
  consolidate into a shared package.

---

## 5. String Isolation & Path Builders

**Largely N/A.**

- `app/email.go` already centralizes link-building in one helper
  (`LinkEmailComposer.build`, lines 79–95) rather than scattering
  `fmt.Sprintf` calls — this is the pattern the original review asked
  `download-artifact/main.go` to move toward, already in place here.
- **Test-suite hardcoding**: there are no `_test.go` files anywhere in this
  repo currently, so there's nothing to extract into constants/builders. This
  is a separate gap worth flagging on its own (no automated tests exist for
  `auth`, `user`, or `app`), but it's outside the scope of "de-duplicate
  hardcoded strings in tests" since the tests don't exist yet.

---

## 6. Package Modularization & Cleanup

**N/A — repo is already small and clean.**

- **File length**: largest file is `auth/service.go` at 562 lines, well
  under the 1,000-line split threshold. No file in the repo needs splitting.
- **Shared file permissions**: as noted in §4, there's only one permission
  constant in the whole repo — no duplication exists to consolidate.
- **Deprecated/unused directories**: none found. Directory tree (`auth`,
  `auth/cache(/valkey)`, `auth/jwt`, `auth/password`, `auth/postgres(/db)`,
  `auth/totp`, `user`, `user/postgres(/db)`, `app`, `cmd/gen`, `internal/acl`,
  `internal/pg`, `migrate`, `migrations`) is all live, referenced code — no
  equivalent of the unused `compilebackend` adapter directory exists here.

---

## Summary — Actionable Items Only

1. `app/service.go:23-71` — reorder so both types (`Config`, `App`) precede
   both functions (`setDefaults`, `New`).
2. `app/constants.go:34-40` — add a per-constant GoDoc comment to
   `EmailVerifyBody`, `EmailChangeSubject`, `EmailChangeBody`,
   `PasswordResetSubject`, `PasswordResetBody` (currently only
   `EmailVerifySubject` has one).
3. `app/email.go:62-77` — optional: promote the three inline `action`
   strings to named constants alongside the existing `*Subject` constants,
   for consistency.

Everything else in the source checklist either doesn't apply to this repo's
current shape (no multi-command CLI, no daemon process, no files over 1,000
lines, no unused directories, no duplicate enums, no MIME strings, no inline
anonymous types, no `Req`/`Res` abbreviations) or was already resolved in
prior commits (`14e8fed`, `6059f56`).
