---
title: Bind the email-change token to the address it confirms
priority: p2
section: identity
topics:
    - security
---
## Problem

`account.go:172-194` applies whatever address is pending. `recovery.go:85-91` (and password change) leave the pending change and its token alive.

## Risk

Interleaved requests can verify an address the requester does not own; a hijacker's pending change survives the victim's password reset.

## Fix

Store the address or its digest with the token and confirm only that address. Revoke email-change and magic-link tokens and clear the pending address on reset and change.

## Done when

Tests cover the interleaving and the reset case.

## Source

Security review of 2026-12-03. Re-read in source by a second pass; not exploited.
