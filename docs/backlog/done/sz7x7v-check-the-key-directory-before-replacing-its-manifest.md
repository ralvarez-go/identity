---
title: Check the key directory before replacing its manifest
priority: p2
section: identity
---
## Why

`internal/keyrotation/keyrotation.go` renames the new manifest into place and only then runs `jwt.LoadKeyDir`. A failed
check leaves the broken manifest live, and the next issuer restart fails.

## Done when

A rotation that fails the check leaves the previous manifest.

Done (2026-12-26): Added `Dir.verifyCandidate` in
`internal/keyrotation/keyrotation.go` to copy the candidate manifest and
referenced key files into a temp dir and validate them with `jwt.LoadKeyDir`
before atomically replacing the live manifest. Added
`TestFailedCheckLeavesPreviousManifestIntact` in
`internal/keyrotation/keyrotation_test.go`. Verified
`go test -race ./internal/keyrotation/... ./auth/... .` (788 passed) and
`golangci-lint run ./internal/keyrotation/... ./auth/...` (0 issues).
