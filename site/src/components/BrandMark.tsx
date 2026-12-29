/**
 * Single source of truth for the `identity` Concept 3 ("lattice-gate") SVG mark.
 * Four inward-facing corner brackets enclose a rotated precision diamond core.
 * Geometry constants are reused by the Three.js core and the isometric SVG fallback.
 */

export const GATE_BRACKET_PATHS: readonly string[] = [
  'M4.5 11.5 L4.5 4.5 L11.5 4.5',
  'M20.5 4.5 L27.5 4.5 L27.5 11.5',
  'M27.5 20.5 L27.5 27.5 L20.5 27.5',
  'M11.5 27.5 L4.5 27.5 L4.5 20.5',
];

export const DIAMOND_CORE_POINTS = '16,10 22,16 16,22 10,16';

export const DIAMOND_CORE_COORDS: ReadonlyArray<readonly [number, number]> = [
  [16, 10],
  [22, 16],
  [16, 22],
  [10, 16],
];

type BrandMarkSize = 'sm' | 'md' | 'lg' | 'xl';
type BrandMarkVariant = 'badge' | 'bare' | 'emblem';

export function BrandMark({
  size = 'md',
  variant = 'badge',
  className,
}: {
  size?: BrandMarkSize;
  variant?: BrandMarkVariant;
  className?: string;
}) {
  const classes = ['brand__mark', `brand__mark--${size}`, `brand__mark--${variant}`, className]
    .filter(Boolean)
    .join(' ');

  return (
    <svg className={classes} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      {variant === 'badge' && <rect className="brand__plate" width="32" height="32" fill="var(--surface-raised)" />}
      {variant === 'emblem' && (
        <g className="brand__reticle" stroke="var(--border-control)" strokeWidth="0.65" strokeOpacity="0.65">
          <line x1="16" y1="1.5" x2="16" y2="5.5" />
          <line x1="16" y1="26.5" x2="16" y2="30.5" />
          <line x1="1.5" y1="16" x2="5.5" y2="16" />
          <line x1="26.5" y1="16" x2="30.5" y2="16" />
        </g>
      )}
      <g className="brand__brackets" fill="none" stroke="var(--text-strong)" strokeWidth="2.6" strokeLinecap="square">
        {GATE_BRACKET_PATHS.map((d) => (
          <path key={d} d={d} />
        ))}
      </g>
      <polygon className="brand__core" points={DIAMOND_CORE_POINTS} fill="var(--accent-solid)" />
    </svg>
  );
}
