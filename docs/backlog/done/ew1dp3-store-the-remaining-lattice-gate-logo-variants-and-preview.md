---
title: Store the remaining lattice-gate logo variants and preview
priority: p3
section: identity
topics:
    - site
---
## Why
The `lattice-gate` brand kit adopted in `ad8s1t` stored only the light/dark mark, wordmark, and lockup SVG files. The final asset pack also includes the 16x16 adaptive favicon, `currentColor` variants, and a theme/accent preview page.

## Work
- Added `site/public/logo/03-lattice-gate/favicon-auto.svg` (16x16 `prefers-color-scheme` adaptive favicon).
- Added `mark-current.svg`, `wordmark-current.svg`, and `lockup-current.svg` (`currentColor` variants).
- Added `site/public/logo/03-lattice-gate/preview.html` (theme and accent preview page).
- Left existing light/dark files and `site/public/favicon.svg` untouched.

## Done when
All missing variants and the preview page are stored alongside the `lattice-gate` kit.
