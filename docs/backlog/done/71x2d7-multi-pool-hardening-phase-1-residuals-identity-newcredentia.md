---
title: 'Multi-pool hardening, phase 1 residuals'
priority: p1
section: identity
topics:
    - identity
---

`identity.NewCredentialRevoker` over the auth/PAT stores (`RevokeSharedByPool`/`RevokeUserApplication` in memory and Postgres, wired through `tenancy.WithCredentialRevoker`), the end-to-end matrix rows for a magic link, a trusted device, a pending 2FA and an OAuth/WebAuthn ceremony moved between applications, the one-transaction apply of an approval (`tenancy.ApprovalApplier`), and migration 041 extending `ott_kind` with `magic_link` and `email_code`; the new Postgres tests reuse the package fixtures and keep repeated SQL in constants, and `ApprovalVote.Decision` is the typed `tenancy.ApprovalDecision`

plan: [multi-pool hardening](../../plans/2026-10-29-multi-pool-hardening.md)
design: [multi-pool hardening](../../designs/2026-10-29-multi-pool-hardening.md)
change: [phase 1 residuals](../../changes/2026-10-29-multi-pool-phase-1-residuals.md)
