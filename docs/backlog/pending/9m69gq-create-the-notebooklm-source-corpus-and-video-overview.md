---
title: Create the NotebookLM source corpus and video overview
priority: p3
section: identity
topics:
    - docs
    - video
    - notebooklm
---
Build a grounded source corpus for Gemini Notebook (NotebookLM) with `notebook-source-writer`, then generate the video overview.

Planned corpus under `docs/learning/identity/`:
- `00-overview.md`: the identity bounded context and the ideas worth a video.
- `01-anatomy-of-identity.md`: users, authentication, sessions, TOTP/2FA, WebAuthn, RBAC and tenancy.
- `PROMPTS.md`: upload order, video/audio prompts, study questions and verification checks.

Video ideas:
- "Anatomy of an identity bounded context"
- "Sessions, TOTP and WebAuthn in one library"

Acceptance: `scripts/check_corpus.py docs/learning/identity --repo .` passes, `PROMPTS.md` has video and audio prompts, and the generated video overview is reviewed for citations, grounded numbers and code references.