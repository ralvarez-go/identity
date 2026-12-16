---
title: Parse PHC and Valkey reply fields without magic indexes
priority: p3
section: identity
topics:
    - refactor
    - parsing
---
The hardcoded-index audit found positional field access in the identity parsers:

- `auth/argon2id/argon2id.go:278-281` — `parts[0]..parts[3]` are PHC string version/params/salt/key fields; decode them through a small `phcParams` struct/parser instead of indexing directly.
- `auth/valkey/perm.go:134` — `res[2].AsBytes()` indexes the Lua script reply; name the reply slot or decode it into a typed result.

Done when the parsers expose named fields and the package tests pass.

## Done 2026-12-16

Added `phcParams` parser for PHC strings and named DoMulti reply slots for the Valkey perm cache; `go test ./auth/argon2id ./auth/valkey` passes.
