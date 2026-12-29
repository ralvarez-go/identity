import { useState } from 'react';

import { GUIDES } from '../data/content';

const CATEGORIES = [
  { id: 'all', label: 'All' },
  { id: 'security', label: 'Security & crypto' },
  { id: 'postgres', label: 'Multi-pool & RLS' },
  { id: 'auth', label: 'Auth & upgrades' },
];

export function GuidesPage() {
  const [category, setCategory] = useState('all');
  const [query, setQuery] = useState('');

  const q = query.trim().toLowerCase();
  const visible = GUIDES.filter((item) => {
    const catOk = category === 'all' || item.categories.includes(category);
    const qOk = !q || `${item.title} ${item.summary} ${item.file}`.toLowerCase().includes(q);
    return catOk && qOk;
  });

  return (
    <div className="container doc-page">
      <div className="doc-header">
        <h1 className="doc-header__title">Guides</h1>
        <p className="doc-header__desc">
          Operational runbooks and architectural guides sourced directly from <code>docs/guides/</code> in the
          repository.
        </p>
      </div>

      <div className="filter-bar">
        <fieldset className="filter-chips">
          <legend className="sr-only">Filter guides by topic</legend>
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
            {visible.length} of {GUIDES.length} shown
          </span>
          <input
            className="search-input"
            type="search"
            placeholder="Filter guides..."
            aria-label="Filter guides"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      {visible.length > 0 ? (
        <div className="catalog-grid">
          {visible.map((guide) => (
            <article key={guide.id} id={guide.id} className="catalog-card">
              <div className="catalog-card__top">
                <h3>{guide.title}</h3>
                <span className={`pill${guide.accent ? ' pill--accent' : guide.warn ? ' pill--warn' : ''}`}>
                  {guide.badge}
                </span>
              </div>
              <p className="catalog-card__desc">{guide.summary}</p>
              <span className="catalog-card__path">{guide.file}</span>
            </article>
          ))}
        </div>
      ) : (
        <div className="empty-state">No guides match that filter. Clear the search box or pick "All".</div>
      )}
    </div>
  );
}
