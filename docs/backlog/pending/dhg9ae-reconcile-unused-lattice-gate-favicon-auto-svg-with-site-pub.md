---
title: Reconcile unused lattice-gate/favicon-auto.svg with site/public/favicon.svg
priority: p3
section: identity
topics:
    - brand
    - favicon
    - site
---
`site/public/logo/lattice-gate/favicon-auto.svg` is an adaptive 16-unit cut that is never referenced, while `site/public/favicon.svg` ships a fixed dark `rx="6"` 32-unit tile.

## Acceptance

- Decide between the fixed `rx="6"` 32u tile and the adaptive 16u `favicon-auto.svg`, keep one canonical source, and remove the unused drift.
- Consider adding `apple-touch-icon.png` (180x180 opaque) on `site/`.
