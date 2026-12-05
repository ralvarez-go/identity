---
title: Test every registered algorithm and gate crypto imports
priority: p3
section: identity
topics:
    - security
    - post-quantum
blocked_by:
    - tmn3yq
---
## Why

A new algorithm needs the same guarantees as the old one.

## Work

One conformance suite over all registered schemes; an `internal/archtest` rule limiting crypto imports to adapters, with current exceptions recorded and only allowed to shrink.

## Done when

`task check` fails on a new crypto import outside the allowed packages.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
