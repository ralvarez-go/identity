import { useState } from 'react';

interface StackPlane {
  id: string;
  rank: string;
  title: string;
  meta: string;
  detail: string;
  modifier: string;
}

const PLANES: StackPlane[] = [
  {
    id: 'adapters',
    rank: 'Rank 3',
    title: 'Adapters & edge',
    meta: 'postgres · valkey · jwt · argon2id · webauthn · gin · otel',
    detail:
      'Concrete implementations wrap drivers, HTTP routers, and crypto primitives. Replacing any provider touches one adapter package.',
    modifier: 'iso-stack__plane--top',
  },
  {
    id: 'slices',
    rank: 'Ranks 1–2',
    title: 'Root & vertical slices',
    meta: 'identity · user · auth · org · oauth · pat · serviceaccount',
    detail:
      'Pure domain entities, narrow ports, and cross-slice use cases. Zero imports of pgx, net/http, golang-jwt, or crypto libraries.',
    modifier: 'iso-stack__plane--mid',
  },
  {
    id: 'leaves',
    rank: 'Rank 0',
    title: 'Leaves',
    meta: 'tokenhash · scope · embedded migrations',
    detail:
      'Dependency-free foundation packages carrying bearer digests, context-bound tenant/pool scope, and versioned goose SQL.',
    modifier: 'iso-stack__plane--low',
  },
  {
    id: 'postgres',
    rank: 'DB layer',
    title: 'Postgres FORCE RLS',
    meta: 'app.pool_id · app.tenant_id · BYPASSRLS platform role',
    detail:
      'Transaction-local set_config isolates every pooled query. Unscoped application-role queries read zero rows and triggers protect pools.',
    modifier: 'iso-stack__plane--base',
  },
];

export function IsoStack() {
  const [active, setActive] = useState<StackPlane>(PLANES[1] as StackPlane);
  const [exploded, setExploded] = useState(true);

  return (
    <div className="iso-widget">
      <div className="iso-widget__toolbar">
        <span className="small muted mono">Interactive 3D architectural plane stack</span>
        <button
          type="button"
          className="filter-chip"
          aria-pressed={exploded}
          onClick={() => setExploded((prev) => !prev)}
        >
          {exploded ? 'Collapse layers' : 'Explode layers'}
        </button>
      </div>

      <div className="iso-widget__grid">
        <div className={`iso-stage${exploded ? ' iso-stage--exploded' : ''}`}>
          <div className="iso-stack">
            {PLANES.map((plane) => {
              const isSelected = active.id === plane.id;
              return (
                <button
                  key={plane.id}
                  type="button"
                  aria-pressed={isSelected}
                  className={`iso-stack__plane ${plane.modifier}${isSelected ? ' iso-stack__plane--active' : ''}`}
                  onClick={() => setActive(plane)}
                  onMouseEnter={() => setActive(plane)}
                >
                  <span className="iso-stack__row">
                    <span className="iso-stack__title">{plane.title}</span>
                    <span className="iso-stack__rank">{plane.rank}</span>
                  </span>
                  <span className="iso-stack__meta">{plane.meta}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="iso-detail" aria-live="polite">
          <span className="pill pill--accent">{active.rank}</span>
          <h3 className="mt-3">{active.title}</h3>
          <p className="muted mt-2">{active.detail}</p>
          <div className="iso-detail__pkgs mt-3">{active.meta}</div>
        </div>
      </div>
    </div>
  );
}
