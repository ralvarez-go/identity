import { useState } from 'react';

import {
  COOKIE_BUDGET_ENTRIES,
  COOKIE_ENCODING_TAGS,
  COOKIE_LIMIT_BYTES,
  COOKIE_SCALE_MAX_BYTES,
  CRYPTO_HOME_NODES,
  RLS_POOL_OPTIONS,
  RLS_SAMPLE_ROWS,
  type RlsPoolChoice,
} from '../data/visuals';

const COMPACT_BUDGET_ROWS = COOKIE_BUDGET_ENTRIES.filter((entry) => entry.id !== 'mldsa65');
const FMT_NUM = new Intl.NumberFormat('en-US');

export function CryptoIsolationVisual({ homeCount, exceptionCount }: { homeCount: number; exceptionCount: number }) {
  const visibleHomes = CRYPTO_HOME_NODES.slice(0, Math.min(homeCount, CRYPTO_HOME_NODES.length));

  return (
    <div className="pillar-vis" aria-hidden="true">
      <svg className="pillar-vis__ring-svg" viewBox="0 0 200 184" fill="none" aria-hidden="true">
        <circle cx="100" cy="92" r="72" className="pvis__orbit" />
        <circle cx="100" cy="92" r="42" className="pvis__shield" />
        {visibleHomes.map((node) => (
          <line
            key={`spoke-${node.label}`}
            x1={node.x}
            y1={node.y}
            x2={node.spokeX}
            y2={node.spokeY}
            className="pvis__spoke"
          />
        ))}
        {visibleHomes.map((node) => (
          <g key={node.label} transform={`translate(${node.x} ${node.y})`}>
            <rect x="-14" y="-9" width="28" height="18" className="pvis__home" />
            <text y="3" textAnchor="middle" className="pvis__home-txt">
              {node.label}
            </text>
          </g>
        ))}

        <polygon points="100,72 120,92 100,112 80,92" className="pvis__core" />
        <text x="100" y="95" textAnchor="middle" className="pvis__core-txt">
          0
        </text>
      </svg>
      <div className="pillar-vis__foot">
        <span className="pvis__chip">{homeCount} homes allowed</span>
        <span className="pvis__chip pvis__chip--warn">{exceptionCount} legacy ↓</span>
      </div>
    </div>
  );
}

export function PqcAgilityVisual() {
  return (
    <div className="pillar-vis" aria-hidden="true">
      <div className="pvis-bars">
        {COMPACT_BUDGET_ROWS.map((row) => (
          <div key={row.id} className="pvis-bars__row">
            <span className="pvis-bars__label">{row.shortLabel}</span>
            <div className="pvis-bars__track">
              {row.id === 'split' ? (
                <>
                  <span className="pvis-bars__fill pvis-bars__fill--split-a" />
                  <span className="pvis-bars__fill pvis-bars__fill--split-b" />
                </>
              ) : (
                <span className={`pvis-bars__fill pvis-bars__fill--${row.barClass}`} />
              )}
            </div>
            <span className="pvis-bars__val">{row.compactSizeLabel}</span>
          </div>
        ))}
        <div className="pvis-bars__axis">
          <span>0 B</span>
          <span className="pvis-bars__limit">{FMT_NUM.format(COOKIE_LIMIT_BYTES)} B cap</span>
          <span>{FMT_NUM.format(COOKIE_SCALE_MAX_BYTES)} B</span>
        </div>
      </div>
      <div className="pillar-vis__foot">
        {COOKIE_ENCODING_TAGS.map((tag) => (
          <span key={tag} className="pvis__chip">
            {tag}
          </span>
        ))}
      </div>
    </div>
  );
}

export function RlsToggleVisual() {
  const [pool, setPool] = useState<RlsPoolChoice>('unset');
  const visibleCount = pool === 'unset' ? 0 : RLS_SAMPLE_ROWS.filter((row) => row.pool === pool).length;

  return (
    <div className="pillar-vis">
      <fieldset className="pvis-rls__controls">
        <legend className="sr-only">Simulate app.pool_id session variable</legend>
        {RLS_POOL_OPTIONS.map((option) => {
          const active = pool === option;
          const warnClass = active && option === 'unset' ? ' is-warn' : '';
          return (
            <button
              key={option}
              type="button"
              className={`pvis-rls__btn${active ? ` is-active${warnClass}` : ''}`}
              aria-pressed={active}
              onClick={() => setPool(option)}
            >
              {option}
            </button>
          );
        })}
      </fieldset>

      <div className="pvis-rls__table" aria-live="polite">
        {RLS_SAMPLE_ROWS.map((row) => {
          const visible = pool !== 'unset' && row.pool === pool;
          return (
            <div key={row.id} className={`pvis-rls__row${visible ? ' is-visible' : ' is-blocked'}`}>
              <span className="pvis-rls__pool">{row.pool}</span>
              <span className="pvis-rls__email">{visible ? row.email : 'blocked by RLS'}</span>
              <span className="pvis-rls__status">{visible ? 'allow' : '0'}</span>
            </div>
          );
        })}
      </div>

      <div className="pillar-vis__foot">
        <span className={`pvis__chip${pool === 'unset' ? ' pvis__chip--warn' : ''}`}>
          {pool === 'unset' ? '0 rows returned' : `${visibleCount} rows (${pool})`}
        </span>
        <span className="pvis__chip">FORCE RLS</span>
      </div>
    </div>
  );
}
