---
title: Make docs_lint pass (7 errors)
priority: p3
section: identity
---
## Why
`docs_lint.py docs` reports 7 errors and 15 warnings as of 2026-12-29, so the repository's docs gate cannot pass clean; examples:
- `ERROR archive/2026-07-04-webplatform-repo-spec.md: broken link: ../../../webpush`
- `ERROR backlog/pending/9a4xvj-identity-audit-one-recorder-with-a-mapper-seam.md: broken link: ../designs/2026-11-21-audit-ownership.md`
- `ERROR designs/2026-07-04-webauthn-extension.md: broken link: ../../../webpush`
- `ERROR designs/2026-11-21-audit-ownership.md: related path not found: ../lib/docs/designs/2026-11-13-estate-surfaces-plan.md`
- `ERROR designs/2026-11-21-audit-ownership.md: related path not found: backlog/pending/rf8t26-decide-whether-audit-is-one-recorder-for-every-app.md`
- `ERROR designs/2026-11-21-audit-ownership.md: status 'accepted' not in ['active', 'done', 'draft', 'obsolete']`
- ... and 1 more.

## Work
Fix the broken links/frontmatter/related paths (or point cross-repo links at the new module paths), keeping warnings from growing; do not rewrite accepted ADR bodies or review bodies.

## Done when
`python3 ~/.config/opencode/skills/docs-architect/scripts/docs_lint.py docs` exits 0 with 0 errors; warnings are not new.
