/**
 * Single source of truth for the `identity` nested-hexagon SVG brand mark.
 * Geometry constants are also reused by the Three.js core prism so the 2D logo
 * and 3D architecture centerpiece share identical proportions.
 */

export const OUTER_HEX_POINTS: ReadonlyArray<readonly [number, number]> = [
  [16, 4.5],
  [26, 10.25],
  [26, 21.75],
  [16, 27.5],
  [6, 21.75],
  [6, 10.25],
];

export const INNER_HEX_POINTS: ReadonlyArray<readonly [number, number]> = [
  [16, 10.25],
  [21, 13.1],
  [21, 18.9],
  [16, 21.75],
  [11, 18.9],
  [11, 13.1],
];

export const OUTER_HEX_PATH = 'M16 4.5 26 10.25v11.5L16 27.5 6 21.75v-11.5L16 4.5Z';
export const INNER_HEX_PATH = 'M16 10.25 21 13.1v5.8L16 21.75 11 18.9v-5.8L16 10.25Z';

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
      {variant === 'badge' && (
        <rect className="brand__plate" width="32" height="32" fill="currentColor" fillOpacity="0.08" />
      )}
      {variant === 'emblem' && (
        <circle
          className="brand__orbit"
          cx="16"
          cy="16"
          r="14.5"
          stroke="var(--text-accent)"
          strokeOpacity="0.32"
          strokeWidth="0.7"
          strokeDasharray="2 2.5"
        />
      )}
      <path
        className="brand__hex-outer"
        d={OUTER_HEX_PATH}
        stroke="var(--text-accent)"
        strokeWidth="1.85"
        strokeLinejoin="round"
      />
      <path
        className="brand__hex-inner"
        d={INNER_HEX_PATH}
        fill="var(--text-accent)"
        fillOpacity="0.18"
        stroke="var(--text-accent)"
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      <circle className="brand__core" cx="16" cy="16" r="2.2" fill="var(--text-accent)" />
    </svg>
  );
}
