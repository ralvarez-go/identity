---
title: 'Add a step-up (CAPTCHA) before a login lockout for the case a per-client key does not cover'
priority: p3
section: identity
topics:
    - identity
---

`WithStepUp(StepUpConfig{Verifier, After})`, the `auth.ChallengeVerifier` port, `auth.ErrChallengeRequired`, `LoginWithChallenge`, and 428 in `identitygin`; after N failures per address across IPs, a proof is demanded

review: [identitygin audit](../../reviews/2026-10-27-identitygin-audit.md)
change: [step-up challenge](../../changes/2026-10-28-step-up-challenge.md)
