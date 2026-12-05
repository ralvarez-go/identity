---
title: Require fresh authentication to enrol a passkey or TOTP
priority: p2
section: identity
topics:
    - security
---
## Problem

`webauthn.go:14-47`, `totp.go:17-78`, `gin/passkeys.go:136-181` accept a session of any age.

## Risk

A stolen session can register an attacker passkey that survives a password reset, or enrol TOTP and lock the owner out.

## Fix

Add claims-taking `Fresh` variants and use them in the gin routes.

## Done when

Stale, impersonated and PAT callers are refused in tests.

## Source

Security review of 2026-12-03. Re-read in source by a second pass; not exploited.
