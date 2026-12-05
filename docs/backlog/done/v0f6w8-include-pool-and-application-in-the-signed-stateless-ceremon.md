---
title: Include pool and application in the signed stateless ceremony
priority: p3
section: identity
topics:
    - security
---
## Problem

`auth/ceremony.go:157-186`: the MAC omits `PoolID` and `AppID`, and the gin wire drops them.

## Risk

Without a `CeremonyStore` the scope binding of ADR 0008 is absent.

## Fix

MAC and carry both, or require a store.

## Done when

A ceremony replayed in another scope is refused.

## Source

Security review of 2026-12-03. Single review pass, source-traced; confirm before fixing. Not exploited.
