---
title: Report an identity outage as 503
priority: p2
section: identity
---
## Why

ralvapass `client` returns its own `ErrUnavailable`, which does not wrap `auth.ErrUnavailable`, and `gin` RequireAuth
answers 500 for either. ralvafi and repuestos each carry an `outageProbe` workaround; ralvagym has none.

## Work

The client wraps the library sentinel; `gin` answers 503 for it. Additive.

## Done when

The two probes are gone and an outage is a 503 in the three applications.
