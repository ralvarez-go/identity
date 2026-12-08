---
title: Take in the verifier wiring and passkey codec apps copy
priority: p3
section: identity
---
## Why

Four applications carry the same `acceptedAlgorithms()` with an EdDSA and ML-DSA-65 default, though only ML-DSA-65 is
issued now; three carry `revocationFor`; the WebAuthn ceremony codec exists three times.

## Work

Additive helpers in `auth/jwt`, `auth/valkey` and `gin` or `auth`. An empty `Accept` still means EdDSA only, so the
helper cannot just be deleted.

## Done when

The applications use the library helpers and the next algorithm change is one edit.
