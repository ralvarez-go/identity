import { lazy, Suspense, useEffect, useState } from 'react';

import { DIAMOND_CORE_POINTS, GATE_BRACKET_PATHS } from './BrandMark';
import { CornerFrame } from './CornerFrame';

const HeroLatticeCanvas = lazy(() =>
  import('./scene/HeroLatticeCanvas').then((mod) => ({ default: mod.HeroLatticeCanvas })),
);

function HeroLatticeFallback() {
  return (
    <svg
      className="hero-lattice__svg"
      viewBox="0 0 420 420"
      role="img"
      aria-label="Isometric lattice-gate optical core representing go.ralva.dev/identity/v3"
    >
      <defs>
        <pattern id="hero-dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
          <circle cx="12" cy="12" r="0.9" className="hero-lattice__dot" />
        </pattern>
      </defs>

      <rect width="420" height="420" fill="url(#hero-dot-grid)" opacity="0.55" />

      <g className="hero-lattice__rings" transform="translate(210 210)">
        <ellipse rx="158" ry="62" transform="rotate(-18)" className="hero-lattice__ring" />
        <ellipse rx="126" ry="126" className="hero-lattice__ring hero-lattice__ring--dashed" />
        <ellipse rx="94" ry="38" transform="rotate(28)" className="hero-lattice__ring hero-lattice__ring--accent" />
        <circle r="158" className="hero-lattice__ring hero-lattice__ring--outer" />
      </g>

      <g className="hero-lattice__links" transform="translate(210 210)">
        <line x1="0" y1="0" x2="0" y2="-126" />
        <line x1="0" y1="0" x2="109" y2="-63" />
        <line x1="0" y1="0" x2="109" y2="63" />
        <line x1="0" y1="0" x2="0" y2="126" />
        <line x1="0" y1="0" x2="-109" y2="63" />
        <line x1="0" y1="0" x2="-109" y2="-63" />
      </g>

      <g className="hero-lattice__nodes" transform="translate(210 210)">
        <circle cx="0" cy="-126" r="5" />
        <circle cx="109" cy="-63" r="5" />
        <circle cx="109" cy="63" r="5" />
        <circle cx="0" cy="126" r="5" className="hero-lattice__node--warn" />
        <circle cx="-109" cy="63" r="5" />
        <circle cx="-109" cy="-63" r="5" />
      </g>

      <g transform="translate(210 210) scale(3.4) translate(-16 -16)">
        <g className="hero-lattice__brackets">
          {GATE_BRACKET_PATHS.map((d) => (
            <path key={d} d={d} />
          ))}
        </g>
        <polygon points={DIAMOND_CORE_POINTS} className="hero-lattice__diamond" />
      </g>
    </svg>
  );
}

export function HeroLattice({
  sliceCount,
  migrationCount,
  cryptoHomeCount,
}: {
  sliceCount: number;
  migrationCount: number;
  cryptoHomeCount: number;
}) {
  const [mounted, setMounted] = useState(false);
  const [webglOk, setWebglOk] = useState(true);
  const [reducedMotion, setReducedMotion] = useState(false);

  useEffect(() => {
    setMounted(true);
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  return (
    <div className="hero-lattice">
      <CornerFrame />

      <div className="hero-lattice__hud hero-lattice__hud--top" aria-hidden="true">
        <span className="hero-lattice__status">
          <i className="hero-lattice__pulse" />
          lattice-gate core
        </span>
        <span className="hero-lattice__coord">rank 2 · inward</span>
      </div>

      <div className="hero-lattice__viewport">
        {mounted && webglOk && !reducedMotion ? (
          <Suspense fallback={<HeroLatticeFallback />}>
            <HeroLatticeCanvas onUnavailable={() => setWebglOk(false)} />
          </Suspense>
        ) : (
          <HeroLatticeFallback />
        )}
      </div>

      <div className="hero-lattice__hud hero-lattice__hud--bottom" aria-hidden="true">
        <span className="hero-lattice__chip">{sliceCount} slices</span>
        <span className="hero-lattice__chip">{cryptoHomeCount} crypto homes</span>
        <span className="hero-lattice__chip">{migrationCount} sql</span>
        <span className="hero-lattice__chip hero-lattice__chip--warn">force rls</span>
      </div>
    </div>
  );
}
