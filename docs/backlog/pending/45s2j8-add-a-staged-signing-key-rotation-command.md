---
title: Add a staged signing key rotation command
priority: p3
section: identity
topics:
    - security
    - post-quantum
---
## Why

Rotation works through `KeyedConfig.Retired`, but the operator assembles the stages by hand.

## Work

`identity keys rotate`: publish the new key, activate it, retire the old one after token lifetimes, with rollback at each stage. Write key files with mode 600 and never print private keys.

## Done when

A rotation runs end to end in a test with no token rejected before its expiry.

## Source

identity ADR 0012 (crypto agility and post-quantum adoption, proposed).
