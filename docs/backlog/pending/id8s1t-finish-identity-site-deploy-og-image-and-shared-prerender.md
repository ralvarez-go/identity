---
title: 'Finish `identity` site deployment, OG image, and shared multi-route prerender'
priority: p2
section: identity
topics:
    - site
    - docs
---
`site/` now ships a multi-route React 19 + Vite 8 + `@ralvarez-ts/ui-landing`
site prerendered to 9 static routes with strict CSP (`script-src 'self'` hash +
`style-src 'self'`), Biome, Stylelint, and Playwright + `axe-core` gates.

Remaining follow-ups:
- Configure repository variable `SITE_HOST` and secrets `CLOUDFLARE_API_TOKEN`,
  `CLOUDFLARE_ACCOUNT_ID`, then run `.github/workflows/deploy-site.yml` (or
  `task site:deploy`).
- Generate a 1200x630 `site/public/og.png` social preview card and wire
  `og:image` tags in `site/scripts/prerender.mjs` (matching `ralvapass`/`ralvafi`).
- Evaluate lifting `site/src/lib/router.tsx`, multi-route `scripts/prerender.mjs`,
  and `scripts/headers.mjs` into `@ralvarez-ts/ui-landing` before building the
  `ralvasend`, `ralvagym`, and `ralvaskills` sites.
- Embed committed Mermaid diagram SVGs on `/concepts` and `/security` once
  `qk4tcz` renders `docs/diagrams/*.mmd`.
- Add `docs/designs/` or an ADR recording `identity`'s public docs-site hosting
  choice if it should mirror `ralvapass`/`ralvafi` ADRs.
- Expand `site/scripts/headers.mjs` to assert cache headers and CSP across all
  subroutes (not just `/`).

Done means: the site is live on its `SITE_HOST` custom domain, `og.png` is
published and verified by `headers.mjs`, and the multi-route pattern is ready
for sibling sites.
