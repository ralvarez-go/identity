
Done (2026-12-26): Exported `auth.ErrShortPassword` in `auth/errors.go`,
wrapped it in `auth.ErrPasswordTooShort` (`auth/auth.go`), mapped it to
`identity.KindUnprocessable` in `classification.go`, and added a test case in
`classification_test.go`. Verified `go test -race ./internal/keyrotation/... ./auth/... .`
and `golangci-lint run ./internal/keyrotation/... ./auth/... .` (0 issues).

Done (2026-12-26): Exported `auth.ErrShortPassword` in `auth/errors.go`,
wrapped it in `auth.ErrPasswordTooShort` (`auth/auth.go`), mapped it to
`identity.KindUnprocessable` in `classification.go`, and added a test case in
`classification_test.go`. Verified `go test -race ./internal/keyrotation/... ./auth/... .`
(788 passed) and `golangci-lint run ./internal/keyrotation/... ./auth/...` (0 issues).

Done (2026-12-26): Exported `auth.ErrShortPassword` in `auth/errors.go`,
wrapped it in `auth.ErrPasswordTooShort` (`auth/auth.go`), mapped it to
`identity.KindUnprocessable` in `classification.go`, and added a test case in
`classification_test.go`. Verified `go test -race ./internal/keyrotation/... ./auth/... .`
(788 passed) and `golangci-lint run ./internal/keyrotation/... ./auth/...` (0 issues).
