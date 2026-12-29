---
title: Give a short password a matchable error
priority: p2
section: identity
topics:
    - auth
---
Done (2026-12-26): Exported `auth.ErrShortPassword` in `auth/errors.go`,
wrapped it in `auth.ErrPasswordTooShort` (`auth/auth.go`), mapped it to
`identity.KindUnprocessable` in `classification.go`, and added a test case in
`classification_test.go`. Verified `go test -race ./internal/keyrotation/... ./auth/... .`
(788 passed) and `golangci-lint run ./internal/keyrotation/... ./auth/...` (0 issues).
