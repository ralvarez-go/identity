---
title: Fix the data race in gin's fakePerms test
priority: p3
section: identity
topics:
    - testing
---
## Why

`go test -race ./...` in `gin` fails now and then: `fakePerms.GetUserPermissions` in `auth_test.go` counts calls
without synchronization and parallel subtests share it. It happens on a clean checkout.

## Work

Make the counter atomic, or give each subtest its own fake.

## Done when

`go test -race -count=20 ./...` passes in `gin`.

Done 2026-12-08: the call counters of the three fakes are atomic; `go test -race -count=20 ./...` passes in `gin`.
