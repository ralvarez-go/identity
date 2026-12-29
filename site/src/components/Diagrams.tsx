export function MigrateSlicesDiagram() {
  return (
    <figure className="diagram-card">
      <svg
        className="diagram-svg"
        viewBox="0 0 760 220"
        role="img"
        aria-labelledby="diag-migrate-title diag-migrate-desc"
      >
        <title id="diag-migrate-title">Opt-in slice migration graph</title>
        <desc id="diag-migrate-desc">
          Core schema runs first, followed by org and optional dependent slices such as teams. Omitting a prerequisite
          returns ErrMissingSlice before SQL runs.
        </desc>

        <defs>
          <marker
            id="arrow-teal"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="7"
            markerHeight="7"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 9 5 L 0 9 z" className="diagram-arrow-head" />
          </marker>
        </defs>

        <line x1="210" y1="80" x2="292" y2="80" className="diagram-line" markerEnd="url(#arrow-teal)" />
        <line
          x1="210"
          y1="98"
          x2="508"
          y2="148"
          className="diagram-line diagram-line--muted"
          markerEnd="url(#arrow-teal)"
        />
        <line x1="468" y1="80" x2="508" y2="112" className="diagram-line" markerEnd="url(#arrow-teal)" />

        <g className="diagram-node diagram-node--core">
          <rect x="24" y="42" width="186" height="76" rx="0" />
          <text x="40" y="70" className="diagram-text-title">
            core schema
          </text>
          <text x="40" y="92" className="diagram-text-sub">
            identity_schema_version
          </text>
          <text x="40" y="108" className="diagram-text-meta">
            runs first, always
          </text>
        </g>

        <g className="diagram-node">
          <rect x="296" y="42" width="172" height="76" rx="0" />
          <text x="312" y="70" className="diagram-text-title">
            org slice
          </text>
          <text x="312" y="92" className="diagram-text-sub">
            identity_org_schema
          </text>
          <text x="312" y="108" className="diagram-text-meta">
            opt-in migrate.Slice
          </text>
        </g>

        <g className="diagram-node">
          <rect x="512" y="94" width="224" height="76" rx="0" />
          <text x="528" y="122" className="diagram-text-title">
            teams slice (example)
          </text>
          <text x="528" y="144" className="diagram-text-sub">
            After: []string&#123;&quot;org&quot;&#125;
          </text>
          <text x="528" y="160" className="diagram-text-meta">
            separate version table
          </text>
        </g>

        <g className="diagram-callout">
          <rect x="24" y="156" width="504" height="44" rx="0" />
          <text x="40" y="182" className="diagram-text-warn">
            Missing prerequisite returns migrate.ErrMissingSlice before any SQL runs
          </text>
        </g>
      </svg>
      <figcaption className="diagram-card__cap">
        Adapted from <code>docs/diagrams/migrate-slices.mmd</code>. Cross-slice links use plain IDs; foreign keys point
        only into core tables.
      </figcaption>
    </figure>
  );
}

export function TenantRlsDiagram() {
  return (
    <figure className="diagram-card">
      <svg className="diagram-svg" viewBox="0 0 760 210" role="img" aria-labelledby="diag-rls-title diag-rls-desc">
        <title id="diag-rls-title">Edge host resolution to Postgres RLS flow</title>
        <desc id="diag-rls-desc">
          Incoming request host resolves to an application, which populates scope on Go context and sets
          transaction-local app.pool_id in Postgres before querying tenant rows.
        </desc>

        <defs>
          <marker
            id="arrow-rls"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="7"
            markerHeight="7"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 9 5 L 0 9 z" className="diagram-arrow-head" />
          </marker>
        </defs>

        <line x1="176" y1="88" x2="210" y2="88" className="diagram-line" markerEnd="url(#arrow-rls)" />
        <line x1="366" y1="88" x2="400" y2="88" className="diagram-line" markerEnd="url(#arrow-rls)" />
        <line x1="556" y1="88" x2="590" y2="88" className="diagram-line" markerEnd="url(#arrow-rls)" />

        <g className="diagram-node">
          <rect x="20" y="44" width="156" height="88" rx="0" />
          <text x="34" y="72" className="diagram-text-title">
            1. Request host
          </text>
          <text x="34" y="94" className="diagram-text-sub">
            app.example.com
          </text>
          <text x="34" y="114" className="diagram-text-meta">
            host map lookup
          </text>
        </g>

        <g className="diagram-node">
          <rect x="214" y="44" width="152" height="88" rx="0" />
          <text x="228" y="72" className="diagram-text-title">
            2. scope.Context
          </text>
          <text x="228" y="94" className="diagram-text-sub">
            pool + app IDs
          </text>
          <text x="228" y="114" className="diagram-text-meta">
            ADR 0007 / 0009
          </text>
        </g>

        <g className="diagram-node diagram-node--core">
          <rect x="404" y="44" width="152" height="88" rx="0" />
          <text x="418" y="72" className="diagram-text-title">
            3. set_config
          </text>
          <text x="418" y="94" className="diagram-text-sub">
            app.pool_id (local)
          </text>
          <text x="418" y="114" className="diagram-text-meta">
            1 round-trip batch
          </text>
        </g>

        <g className="diagram-node">
          <rect x="594" y="44" width="146" height="88" rx="0" />
          <text x="608" y="72" className="diagram-text-title">
            4. FORCE RLS
          </text>
          <text x="608" y="94" className="diagram-text-sub">
            pool_id match
          </text>
          <text x="608" y="114" className="diagram-text-meta">
            zero rows if unset
          </text>
        </g>

        <text x="20" y="176" className="diagram-text-meta">
          Platform jobs (migrations, pool CRUD, cross-pool pruning) connect via a separate BYPASSRLS role.
        </text>
      </svg>
      <figcaption className="diagram-card__cap">
        Composite foreign keys keep child rows bound to their parent pool so policies evaluate locally without
        subqueries.
      </figcaption>
    </figure>
  );
}
