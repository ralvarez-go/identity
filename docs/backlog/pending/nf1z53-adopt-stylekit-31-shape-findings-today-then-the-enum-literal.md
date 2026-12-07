---
title: 'Adopt stylekit: 31 shape findings today, then the enum-literal rule'
priority: p2
section: identity
topics:
    - tooling
---
This library has no style gate. stylekit v0.4.0 (the house linter the apps run from a test) passes here on the new
enum-literal rule — zero findings, after the type-aware rewrite — and reports 31 pre-existing shape violations, which is
why it cannot be switched on as-is:

```
auth/jwt/keys.go:93              anonymous struct
auth/memory/permcache.go:103     const inside a function
auth/storetest/storetest.go:73,969  anonymous struct
auth/totp/totp.go:17             one-line function
deps.go:176                      anonymous struct
identitytest/matrix.go:706       const inside a function
identitytest/passkey.go:121,122,124,127,170,171  anonymous struct
internal/cli/validate.go:226,242,251   const inside a function
internal/deploycheck/multipool.go:73, pgcatalog.go:38  one-line function
org/postgres/store.go:40, pat/memory|postgres/store.go, serviceaccount/{memory,postgres}/store.go, serviceaccount/service.go:60  one-line function
org/storetest/storetest.go:54, pat/storetest/storetest.go:48,190, serviceaccount/storetest/storetest.go:35, user/storetest/storetest.go:75,611,730  anonymous struct
```

Plan: add `internal/stylecheck/stylecheck_test.go` calling `stylekit.Check("../..")` like the apps do, burn those 31 down
(most are mechanical: name a struct, hoist a const, put a `return` on its own line), then the gate holds the enum rule
too. The alternative — land the gate with a `.stylekit-baseline` and burn it down later — is acceptable, and the file
format survives edits because it keys on `path<TAB>value`.

Left open on purpose: the enum-literal rule's `IncludeTests` half. A fixture sweep in this repo would be large, and the
rule's default (code only) is the part that matters for callers.

Already here: `scripts/check-no-oneline-functions.sh`, `check-no-anonymous-interfaces.sh` and
`check-no-separator-comments.sh`, wired into `task check:style` (the `z7zrdx` guards). Two of the three are stylekit rules
in shell, so the decision this item carries is whether stylekit replaces them (one `go test` gate, no grep scripts) or
whether the enum rule joins them as a fourth script backed by a tiny Go program under `scripts/` — the type-aware check
cannot be written in grep. Whatever wins should be recorded here, because the current split means two vocabularies of
"style gate" in one repo.
