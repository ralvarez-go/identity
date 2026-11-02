---
title: 'CI workflow (`.github/workflows/ci.yml`'
priority: p2
section: identity
topics:
    - global
---

setup-go, build, vet, `go test -race`, 20 min) in 23 repos of `libraries/go`; left out `identitygin`, `identityclient` and `identityotel` until identity v3, and the web repos until their package manager is confirmed
