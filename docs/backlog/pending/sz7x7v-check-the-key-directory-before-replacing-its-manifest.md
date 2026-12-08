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
