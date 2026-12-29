# identity documentation & landing site

Built on the same house stack as `ralvafi/site` and `ralvapass/site`: React 19 + TypeScript (strict) + Vite 8 + `@ralvarez-ts/tokens` + `@ralvarez-ts/ui-landing`, Tailwind v4 (`@theme` only), Biome, Stylelint, Playwright + `axe-core`, and Cloudflare Workers Static Assets — extended with **multi-route SSR prerendering** across all 9 pages.

## Commands

```bash
pnpm install          # needs NODE_AUTH_TOKEN (packages:read on GitHub Packages)
pnpm dev              # gen-data, then vite on :5173
pnpm build            # gen-data, tsc, vite build, prerender 9 routes, hash CSP into dist/_headers
pnpm lint             # Biome + Stylelint
pnpm verify           # Playwright + axe-core + overflow + smoke tests + JS-off check
pnpm headers          # Strict CSP hash (zero 'unsafe-inline'), cache rules, self-hosted fonts
pnpm check            # lint + verify + headers
```

Or from the repo root: `task site:install|dev|build|lint|check|deploy`.

## Routes (prerendered into `dist/<route>/index.html`)

`/` · `/concepts` · `/quickstart` · `/guides` · `/adapters` · `/cli` · `/security` · `/api` · `/changelog`

## Source-counted data

`scripts/gen-data.mjs` reads `go.mod`, `git tag`, `internal/archtest/`, `internal/cli/`, `docs/adr/`, `docs/guides/`, `docs/diagrams/`, and `migrations/` into `src/data/generated.json` (git-ignored) before every dev/build.
