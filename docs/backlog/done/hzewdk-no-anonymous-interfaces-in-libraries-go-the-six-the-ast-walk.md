---
title: 'No anonymous interfaces in `libraries/go`: the six the AST walker found (a `Policy() Policy` assertion in `ratelimit` and `ginkit`, the two `Unwrap` shapes in `termkit`, the `IsPermanent` check in `webpush`, and a redundant duplicate in `grpckit`) are named or dropped; `go-architect` v1.12.0 ships `assets/check-no-anonymous-interfaces.sh` (a `go/ast` walk, because `grep` cannot tell a named declaration from an inline one), documented in §4 and §14'
priority: p3
section: identity
topics:
    - global
---
