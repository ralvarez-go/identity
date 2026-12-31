---
title: Migrate UUID usage from github.com/google/uuid to stdlib uuid
priority: p2
section: identity
topics:
    - go-review-2026-12-31
    - uuid-stdlib
---
## Context
Go 1.27 ships the standard-library `uuid` package (`import "uuid"`, RFC 9562): `UUID [16]byte`, `New`/`NewV4`/`NewV7`, `Parse`/`MustParse`, `Nil`/`Max`, `String`, `AppendText`, `Compare`, `MarshalText`/`UnmarshalText`. Prefer stdlib for new code and migrate direct `github.com/google/uuid` usage where behavior matches.

Evidence in this repo: 3 direct import sites across 3 Go files (2 non-test), and 3 module go.mod files requiring google/uuid. Note google/uuid extras that need replacements: `NewString()` -> `uuid.New().String()`, `NewV7()` error return -> stdlib `NewV7()` returns UUID, `Must(...)`, `NullUUID` -> pointer/optional type, and database `sql.Scanner`/`driver.Valuer` behavior (stdlib UUID only implements text marshaling) — verify pgx/JSON parity.

## Tasks
- [x] Inventory direct imports (including generated code: update the generator rather than hand-editing generated output) and replace `github.com/google/uuid` with stdlib `uuid`; adapt NewV7/NewString/Must/NullUUID call sites.
- [x] Verify JSON/text encoding and database scan/value paths (pgtype.UUID or explicit string conversions where needed); add parity tests for parse/format/DB round-trips.
- [x] Remove `github.com/google/uuid` from go.mod/go.sum per module once imports are gone; run gofmt, module tests, go vet, and `rbg check --root docs/backlog`; commit with detailed Conventional Commits.
