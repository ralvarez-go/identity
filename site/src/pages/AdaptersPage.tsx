import { useState } from 'react';

import { ADAPTERS } from '../data/content';

const CATEGORIES = [
  { id: 'all', label: 'All' },
  { id: 'storage', label: 'Storage & cache' },
  { id: 'crypto', label: 'Crypto & auth' },
  { id: 'companion', label: 'Companion & HTTP' },
  { id: 'testing', label: 'Testing' },
];

export function AdaptersPage() {
  const [category, setCategory] = useState('all');
  const [query, setQuery] = useState('');

  const q = query.trim().toLowerCase();
  const visible = ADAPTERS.filter((item) => {
    const catOk = category === 'all' || item.categories.includes(category);
    const qOk = !q || `${item.name} ${item.badge} ${item.summary}`.toLowerCase().includes(q);
    return catOk && qOk;
  });

  return (
    <div className="container doc-page">
      <div className="doc-header">
        <h1 className="doc-header__title">Adapters</h1>
        <p className="doc-header__desc">
          Concrete implementations of domain ports, isolated to their own slice packages or companion modules. Swap any
          adapter without touching domain code.
        </p>
      </div>

      <div className="filter-bar">
        <fieldset className="filter-chips">
          <legend className="sr-only">Filter adapters</legend>
          {CATEGORIES.map((cat) => (
            <button
              key={cat.id}
              type="button"
              aria-pressed={category === cat.id}
              className={`filter-chip${category === cat.id ? ' filter-chip--active' : ''}`}
              onClick={() => setCategory(cat.id)}
            >
              {cat.label}
            </button>
          ))}
        </fieldset>
        <div className="filter-meta">
          <span className="filter-meta__count" aria-live="polite">
            {visible.length} of {ADAPTERS.length} shown
          </span>
          <input
            className="search-input"
            type="search"
            placeholder="Search adapters..."
            aria-label="Search adapters"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      {visible.length > 0 ? (
        <div className="catalog-grid catalog-grid--3">
          {visible.map((adapter) => (
            <article key={adapter.name} className="catalog-card">
              <div className="catalog-card__top">
                <span className="catalog-card__code">{adapter.name}</span>
                <span className={`pill${adapter.accent ? ' pill--accent' : ''}`}>{adapter.badge}</span>
              </div>
              <p className="catalog-card__desc">{adapter.summary}</p>
            </article>
          ))}
        </div>
      ) : (
        <div className="empty-state">No adapters match that search.</div>
      )}
    </div>
  );
}
