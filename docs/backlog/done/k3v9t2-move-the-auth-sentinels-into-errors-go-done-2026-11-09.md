---
title: 'Move the auth sentinels into `errors.go` (done 2026-11-09)'
priority: p3
section: identity
topics:
    - identity
---

`auth/auth.go` opened with the 39 sentinel errors between the package doc and the interfaces, while `org/` keeps its
own `org/errors.go`. They now live in `auth/errors.go` with a comment on the var block; the package doc stays in
`auth.go`, and `godoclint` allows only one, so the new file opens with the bare clause.

Done 2026-11-09: no identifier, message or wrapping changed; `go build ./...`, `golangci-lint run ./auth/` (0) and
`go test ./auth/` pass.
