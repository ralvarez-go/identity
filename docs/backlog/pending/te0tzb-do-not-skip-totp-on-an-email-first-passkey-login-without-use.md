---
title: Do not skip TOTP on an email-first passkey login without user verification
priority: p2
section: identity
topics:
    - security
---
## Problem

`auth/service_webauthn.go:275-303` issues a token pair with no TOTP check; `auth/webauthn/adapter.go:178` requires user verification only when configured.

## Risk

A stolen touch-only security key plus the victim's email gives a full session.

## Fix

Force user verification, or return the pre-auth step when TOTP is enabled and the assertion lacks it.

## Done when

A test shows an unverified assertion on a TOTP account does not yield a token pair.

## Source

Security review of 2026-12-03. Re-read in source by a second pass; not exploited.
