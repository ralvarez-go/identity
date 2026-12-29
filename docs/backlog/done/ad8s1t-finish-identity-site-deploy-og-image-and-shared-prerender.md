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
  regenerated `site/public/og.png` (`bb2fc95`).
- Updated `site/.env.example` to `SITE_HOST=id.ralva.dev`, added
  `--allow-build=esbuild --allow-build=workerd` to `site/scripts/deploy.mjs`
  for non-interactive `pnpm` v11 deploys, rebuilt with `SITE_URL=https://id.ralva.dev`,
  passed `verify.mjs` + `headers.mjs`, and deployed Worker `identity-docs` live
  at `https://id.ralva.dev` (Version ID `55515b97-5e26-4989-a0ad-abb52cd41197`,
  `HTTP/2 200` with strict CSP + HSTS; verified in headless Chromium,
  `rootTextLen: 7104`; committed in `2198c56`).
- Added `identity` as a public project entry in `ralvarez.dev`
  (`data/repos.json`, `docs/designs/2026-09-30-profile.md`, and
  `src/content/projects/identity.md`; committed in `835c70a`), passed all
  gates (`check`, `test`, `build`, `content:lint`, `links:check`,
  `confidential:check`), and deployed Worker `ralvarezdev` live (Version ID
  `3e82a4be-0a6e-4813-bb63-6eb09043de87`,
  `https://ralvarez.dev/projects/identity/` `HTTP 200`).

- Verified `https://id.ralva.dev/` live across Cloudflare API (Worker
  `identity-docs`, custom domain `enabled: true`), valid TLS 1.3 cert, all 9
  routes + assets returning `HTTP 200`, headless Chromium WebGL rendering, and
  mobile device load.
- Added zero-dependency, strict-CSP-safe syntax highlighting powered by
  `--tok-*` CSS custom properties (`tokens.css`, `components.css`,
  `site/src/lib/highlight.ts`) across `CodeBlock`, `InstallBar`, and
  `CliTerminal` (Go + shell; `--tok-cmt` raised to `#93939d` for WCAG AA).

Remaining:
- Optional: set GitHub Actions variable `SITE_HOST=id.ralva.dev` and secrets
  `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID` so manual
  `.github/workflows/deploy-site.yml` dispatches work in CI as well.
- Optional: disable automatic Cloudflare Web Analytics injection for
  `id.ralva.dev` to silence the strict-CSP block on
  `static.cloudflareinsights.com/beacon.min.js`.
- Push local commits in `ralvarez-go/identity` (through `febca81`) and
  `ralvarez.dev` (`835c70a`) when ready.
- Evaluate lifting `site/src/lib/router.tsx`, `site/src/components/TabBar.tsx`,
  `site/src/components/scene/sceneTheme.ts`, multi-route `scripts/prerender.mjs`,
  and `scripts/headers.mjs` into `@ralvarez-ts/ui-landing` before building the
  `ralvasend`, `ralvagym`, and `ralvaskills` sites.
- Optional: embed additional Mermaid diagram renders once `qk4tcz` renders
  `docs/diagrams/*.mmd`, and add an ADR documenting `identity`'s hosting choice
  if mirroring `ralvapass`/`ralvafi` ADRs.

Done means: the multi-route pattern decision is recorded for sibling sites (and
`id.ralva.dev` is live — achieved).

Closed 2026-12-29: `id.ralva.dev` is live and the site commits are pushed; the remaining optional follow-ups
(CI dispatch variables/secrets, Cloudflare Web Analytics CSP decision, extracting the shared site pieces into
`@ralvarez-ts/ui-landing`, embeds after `qk4tcz`) are tracked in `zwcyay`.
