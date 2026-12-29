---
title: 'Deploy `identity` site and evaluate shared multi-route prerender'
priority: p2
section: identity
topics:
    - site
    - docs
---
`site/` ships a multi-route React 19 + TypeScript (strict) + Vite 8 +
`@ralvarez-ts/ui-landing` site prerendered to 9 static routes with strict CSP
(`script-src 'self'` hash + `style-src 'self'`, zero `'unsafe-inline'`),
1200x630 `public/og.png` social cards, an interactive Three.js 3D architecture
explorer (`Domains`, `Adapters`, `Integrations`, `Flows`) with isometric SVG
fallback, Concept 3 (`lattice-gate`) SVG brand kit and Zinc + Indigo palette,
`motion` tab transitions, CSS 3D isometric layer stack, token-bound SVG
diagrams, reconciled `contracts` (`fakehttp`/`fakeidentity`) references, and
Biome (53 files), Stylelint, and Playwright + `axe-core` gates passing across
all 9 routes.

Done:
- Reconciled `identitytest/fakeidentity` and `fakehttp` references with `6f2f404`.
- Generated 1200x630 `site/public/og.png` (`scripts/og.mjs`) and wired
  `og:image` / `twitter:card="summary_large_image"` tags in `prerender.mjs`.
- Expanded `site/scripts/headers.mjs` to validate CSP hash, `og:image`,
  PNG dimensions, webfonts, and prerendered HTML across all 9 routes.
- Added interactive CSS 3D plane stack (`IsoStack.tsx`), token-bound SVG
  diagrams (`Diagrams.tsx`), and panel motion (`visuals.css`).
- Added lazy-loaded Three.js 3D architecture explorer (`IdentityScene.tsx`,
  `architecture3d.ts`, `scene/{IdentitySceneCanvas,HexSvgFallback,SceneInspector,sceneGeometry,sceneTheme}`)
  with projected node tags, live dark/light theme sync, Pause/Play and orbit
  controls, and SVG fallback (`de24397`).
- Extracted semantic motion/sizing/z-index/translucency tokens into
  `tokens.css`, split `scene.css` out of `visuals.css`, and added reusable
  `TabBar.tsx` with `motion` `layoutId` indicators across `IdentityScene`,
  `BoundaryConsole`, and `CliTerminal` (`de24397`).
- Adopted Concept 3 (`lattice-gate`) brand kit (`site/public/logo/03-lattice-gate/`,
  `favicon.svg`, `BrandMark.tsx`, weight-500 wordmark), aligned `tokens.css` to
  the Zinc + Indigo palette (`#09090B`/`#818CF8` dark, `#FAFAFA`/`#4F46E5` light,
  `--split-second: #a5b4fc` for WCAG AA on `/security`), rebuilt the 3D core and
  SVG fallback as 4 inward corner brackets enclosing a rotated diamond core, and
  regenerated `site/public/og.png`.

Remaining:
- Configure repository variable `SITE_HOST` and secrets `CLOUDFLARE_API_TOKEN`,
  `CLOUDFLARE_ACCOUNT_ID`, then run `.github/workflows/deploy-site.yml` (or
  `task site:deploy`).
- Evaluate lifting `site/src/lib/router.tsx`, `site/src/components/TabBar.tsx`,
  `site/src/components/scene/sceneTheme.ts`, multi-route `scripts/prerender.mjs`,
  and `scripts/headers.mjs` into `@ralvarez-ts/ui-landing` before building the
  `ralvasend`, `ralvagym`, and `ralvaskills` sites.
- Optional: embed additional Mermaid diagram renders once `qk4tcz` renders
  `docs/diagrams/*.mmd`, and add an ADR documenting `identity`'s hosting choice
  if mirroring `ralvapass`/`ralvafi` ADRs.

Done means: the site is live on its `SITE_HOST` custom domain and the
multi-route pattern decision is recorded for sibling sites.
