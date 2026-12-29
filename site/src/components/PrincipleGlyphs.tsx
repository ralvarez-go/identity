import type { PrincipleGlyphId } from '../data/visuals';

export function PrincipleGlyph({ id }: { id: PrincipleGlyphId }) {
  return (
    <svg className="ledger__glyph" viewBox="0 0 36 36" fill="none" aria-hidden="true">
      {id === 'packaging' && (
        <>
          <polygon points="18,4 30,11 30,25 18,32 6,25 6,11" className="glyph__frame" />
          <polyline points="6,11 18,18 30,11" className="glyph__line" />
          <line x1="18" y1="18" x2="18" y2="32" className="glyph__line" />
          <polygon points="18,12 24,15.5 18,19 12,15.5" className="glyph__accent" />
        </>
      )}
      {id === 'hexagonal' && (
        <>
          <polygon points="18,3 31,10.5 31,25.5 18,33 5,25.5 5,10.5" className="glyph__frame" />
          <line x1="18" y1="3" x2="18" y2="12" className="glyph__line" />
          <line x1="31" y1="10.5" x2="23" y2="15" className="glyph__line" />
          <line x1="31" y1="25.5" x2="23" y2="21" className="glyph__line" />
          <line x1="18" y1="33" x2="18" y2="24" className="glyph__line" />
          <line x1="5" y1="25.5" x2="13" y2="21" className="glyph__line" />
          <line x1="5" y1="10.5" x2="13" y2="15" className="glyph__line" />
          <polygon points="18,12 23,18 18,24 13,18" className="glyph__accent" />
        </>
      )}
      {id === 'slices' && (
        <>
          <rect x="4" y="6" width="7" height="24" className="glyph__frame" />
          <rect x="14.5" y="6" width="7" height="24" className="glyph__accent-outline" />
          <rect x="25" y="6" width="7" height="24" className="glyph__frame" />
          <rect x="16" y="13" width="4" height="10" className="glyph__accent" />
        </>
      )}
      {id === 'boundaries' && (
        <>
          <polyline points="11,6 5,6 5,30 11,30" className="glyph__frame" />
          <polyline points="25,6 31,6 31,30 25,30" className="glyph__frame" />
          <line x1="11" y1="18" x2="25" y2="18" className="glyph__line" />
          <rect x="14.5" y="14.5" width="7" height="7" className="glyph__accent" />
        </>
      )}
      {id === 'rls' && (
        <>
          <rect x="4" y="6" width="28" height="24" className="glyph__frame" />
          <line x1="4" y1="14" x2="32" y2="14" className="glyph__warn-line" />
          <line x1="4" y1="22" x2="32" y2="22" className="glyph__line" />
          <rect x="7" y="8.5" width="12" height="3" className="glyph__accent" />
          <rect x="7" y="16.5" width="8" height="3" className="glyph__muted" />
          <rect x="7" y="24.5" width="10" height="3" className="glyph__muted" />
        </>
      )}
    </svg>
  );
}
