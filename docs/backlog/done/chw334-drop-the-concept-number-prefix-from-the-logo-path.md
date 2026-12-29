---
title: Drop the concept-number prefix from the logo path
priority: p3
section: identity
topics:
    - site
---
## Why
The `03-` prefix in `site/public/logo/03-lattice-gate/` was a concept-selection leftover; only one kit exists and nothing in `site/src` references the directory.

## Work
- Renamed `site/public/logo/03-lattice-gate/` to `site/public/logo/lattice-gate/`.

## Done when
The logo kit lives at `site/public/logo/lattice-gate/`.
