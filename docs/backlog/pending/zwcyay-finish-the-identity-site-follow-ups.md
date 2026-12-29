---
title: Finish the identity site follow-ups
priority: p3
section: identity
---
## Why
The `identity` site deploy (`id.ralva.dev`) is live and the multi-route prerender pattern is decided; `ad8s1t` records the completed work and lists optional follow-ups that still have no item of their own.

## Work
- Push `8d787fc` and redeploy `id.ralva.dev` (`site/` 3D hero lattice, volumetric conduits + hover tracing in the 3D architecture explorer, principle glyphs, slice motifs, interactive RLS toggle, shared `sceneConfig`/`sceneGeometry` helpers, `CornerFrame`, and `src/data/visuals.ts` constants; all Biome/Stylelint/Playwright/CSP gates green).
- Set the GitHub Actions variable `SITE_HOST=id.ralva.dev` and secrets `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` so manual `deploy-site.yml` dispatches work in CI.
- Decide whether to disable automatic Cloudflare Web Analytics injection for `id.ralva.dev` (it is blocked by the strict CSP) or allow the beacon in the policy.
- Evaluate lifting `site/src/lib/router.tsx`, `site/src/components/TabBar.tsx`, `site/src/components/CornerFrame.tsx`, `site/src/components/scene/{sceneTheme,sceneGeometry}.ts`, multi-route `scripts/prerender.mjs` and `scripts/headers.mjs` into `@ralvarez-ts/ui-landing` before the `ralvasend`, `ralvagym` and `ralvaskills` sites.
- Embed the rendered Mermaid diagrams in the site once `qk4tcz` renders `docs/diagrams/*.mmd`.

## Done when
Each follow-up is either done or explicitly dropped.
