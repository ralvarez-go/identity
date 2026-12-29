import { BoundaryConsole } from '../components/BoundaryConsole';
import { BrandMark } from '../components/BrandMark';
import { CliTerminal } from '../components/CliTerminal';
import { CodeBlock, InstallBar } from '../components/CodeBlock';
import { IdentityScene } from '../components/IdentityScene';
import { GUIDES, SLICES } from '../data/content';
import { data } from '../data/data';
import { AppLink } from '../lib/router';

const TEST_SNIPPET = `// Production code never imports identitytest
svc := identitytest.NewTestService(t)
u := identitytest.CreateUser(t, svc, "ada@ex.com", "passphrase")
pair := identitytest.LoginAs(t, svc, u)

// For HTTP/Connect fakes (fakehttp, fakeidentity),
// import them from go.ralva.dev/contracts.`;

export function HomePage() {
  return (
    <>
      <section className="hero">
        <div className="container hero__grid">
          <div>
            <div className="hero__meta">
              <span className="pill pill--accent hero__brand-pill">
                <BrandMark size="sm" variant="bare" />
                <span>{data.modulePath}</span>
              </span>
              <span className="pill">Go {data.goVersion}</span>
              <span className="pill">MIT license</span>
            </div>

            <h1>Who a user is, and how they prove it.</h1>
            <p className="lede hero__lede">
              A reusable Go module owning a single bounded context: accounts, sessions, TOTP, WebAuthn passkeys, RBAC,
              multi-tenant Postgres RLS isolation, personal access tokens, service accounts, and an OAuth 2.1
              authorization server for MCP.
            </p>

            <div className="hero__install">
              <InstallBar command={`go get ${data.modulePath}`} />
            </div>

            <div className="hero__actions">
              <AppLink className="button button--primary" href="/quickstart">
                Start quickstart
              </AppLink>
              <AppLink className="button button--secondary" href="/concepts">
                Read concepts
              </AppLink>
              <AppLink className="button button--ghost" href="/api">
                API index
              </AppLink>
            </div>

            <dl className="hero__facts">
              <div className="hero__fact">
                <dt>{data.archSliceCount} bounded slices</dt>
                <dd>Plus scope, tokenhash &amp; migrate</dd>
              </div>
              <div className="hero__fact">
                <dt>{data.coreMigrationCount} migrations</dt>
                <dd>Forward-only goose SQL</dd>
              </div>
              <div className="hero__fact">
                <dt>{data.adrCount} ADRs</dt>
                <dd>Documented invariants</dd>
              </div>
            </dl>
          </div>

          <BoundaryConsole />
        </div>
      </section>

      <section className="section--tight">
        <div className="container">
          <h2 className="sr-only">Core architectural principles</h2>
          <div className="ledger">
            <div className="ledger__item">
              <span className="ledger__dot" aria-hidden="true" />
              <h3>Packaging, not topology</h3>
              <p>
                Code reuse is a shared Go module imported in-process — not a fleet of microservices or a hosted IdP.
              </p>
            </div>
            <div className="ledger__item">
              <span className="ledger__dot" aria-hidden="true" />
              <h3>Hexagonal ports</h3>
              <p>
                Dependencies point strictly inward. Domain packages import no database driver, HTTP router, or crypto
                library.
              </p>
            </div>
            <div className="ledger__item">
              <span className="ledger__dot" aria-hidden="true" />
              <h3>Vertical slices</h3>
              <p>
                Each domain owns its ports, stores, and migrations. Extracting one is a folder move, not a refactor.
              </p>
            </div>
            <div className="ledger__item">
              <span className="ledger__dot" aria-hidden="true" />
              <h3>Coarse boundaries</h3>
              <p>
                Ports speak in plain serializable Go structs, so the same contract works in-process or over Connect RPC.
              </p>
            </div>
            <div className="ledger__item">
              <span className="ledger__dot" aria-hidden="true" />
              <h3>Postgres RLS isolation</h3>
              <p>
                Apps reach identity data only through separate roles and transaction-local <code>app.pool_id</code> row
                policies.
              </p>
            </div>
          </div>
        </div>
      </section>

      <section className="section section--sunken" id="architecture">
        <div className="container">
          <div className="section-head">
            <div>
              <h2>Architecture in 3D</h2>
              <p className="section-head__desc">
                Explore how the <code>lattice-gate</code> core connects vertical slices, concrete adapters, ecosystem
                integrations, and animated request flows — rendered live in WebGL with a token-bound isometric SVG
                fallback.
              </p>
            </div>
            <AppLink className="button button--secondary" href="/concepts#hexagonal">
              Read import ranks
            </AppLink>
          </div>
          <IdentityScene initialMode="domains" />
        </div>
      </section>

      <section className="section">
        <div className="container">
          <div className="section-head">
            <div>
              <h2>Vertical slices</h2>
              <p className="section-head__desc">
                Adopt only the packages your service needs. Import direction and crypto isolation are verified by{' '}
                <code>internal/archtest</code> on every CI run.
              </p>
            </div>
            <AppLink className="button button--secondary" href="/adapters">
              Browse all adapters
            </AppLink>
          </div>

          <div className="bento">
            {SLICES.map((slice) => (
              <AppLink
                key={slice.name}
                href={`/concepts#${slice.name}`}
                className={`bento__card ${slice.wide ? 'bento__card--wide' : 'bento__card--med'}`}
              >
                <div className="bento__top">
                  <span className="bento__name">{slice.name}</span>
                  <span className={`pill${slice.accent ? ' pill--accent' : ''}`}>{slice.tag}</span>
                </div>
                <p className="bento__desc">{slice.summary}</p>
                <div className="bento__tags">
                  {slice.adapters.map((adapter) => (
                    <span key={adapter} className="bento__tag">
                      {adapter}
                    </span>
                  ))}
                </div>
              </AppLink>
            ))}
          </div>
        </div>
      </section>

      <section className="section section--sunken">
        <div className="container">
          <div className="section-head">
            <div>
              <h2>Defense in depth, enforced by tests</h2>
              <p className="section-head__desc">
                Security properties live at the compiler, database, and runtime boundary — counted straight from this
                repository by <code>scripts/gen-data.mjs</code>.
              </p>
            </div>
            <AppLink className="button button--secondary" href="/security">
              Security posture
            </AppLink>
          </div>

          <div className="pillars">
            <div className="pillar">
              <div className="pillar__metric">{data.cryptoHomeCount} homes</div>
              <h3>Crypto isolation gate</h3>
              <p className="pillar__desc">
                <code>internal/archtest/crypto_test.go</code> restricts crypto library imports to {data.cryptoHomeCount}{' '}
                designated packages. The existing list of {data.cryptoExceptionCount} legacy exceptions may only shrink.
              </p>
            </div>
            <div className="pillar">
              <div className="pillar__metric">4,096 B</div>
              <h3>Post-quantum agility</h3>
              <p className="pillar__desc">
                Keyring-versioned TOTP secrets (<code>enc:v&lt;N&gt;:</code>), peppered backup codes (
                <code>h3:v&lt;N&gt;:</code>), and ADR 0013 split-cookie ML-DSA-65 tokens keep algorithms replaceable.
              </p>
            </div>
            <div className="pillar">
              <div className="pillar__metric">2 roles</div>
              <h3>Database-level isolation</h3>
              <p className="pillar__desc">
                <code>rls.Enable()</code> applies <code>ENABLE</code> and <code>FORCE ROW LEVEL SECURITY</code>. The
                application role reads zero rows without <code>app.pool_id</code>; platform tasks use{' '}
                <code>BYPASSRLS</code>.
              </p>
            </div>
          </div>
        </div>
      </section>

      <section className="section">
        <div className="container split-2 split-2--asym">
          <div>
            <h2>Guides written from production</h2>
            <p className="muted mt-2">
              {data.guideCount} runbooks and architectural guides in <code>docs/guides/</code>, paired with{' '}
              {data.diagramCount} Mermaid diagrams kept in sync by CI.
            </p>
            <div className="guide-list mt-4">
              {GUIDES.map((guide) => (
                <AppLink key={guide.id} className="guide-list__row" href={`/guides#${guide.id}`}>
                  <span className="guide-list__title">{guide.title}</span>
                  <span className="guide-list__meta">{guide.badge}</span>
                </AppLink>
              ))}
            </div>
          </div>

          <div>
            <h2>Operator CLI</h2>
            <p className="muted mt-2">
              {data.cliCommandCount} Cobra commands for migrations, keys, crypto rotation, deployment checks, service
              accounts, and audits. Root-admin bootstrap stays at service startup (ADR 0010).
            </p>
            <div className="mt-4">
              <CliTerminal />
            </div>
            <div className="mt-4">
              <AppLink className="button button--secondary" href="/cli">
                Full CLI reference
              </AppLink>
            </div>
          </div>
        </div>
      </section>

      <section className="section section--sunken">
        <div className="container">
          <div className="section-head">
            <div>
              <h2>What you gain, and what you accept</h2>
              <p className="section-head__desc">
                <code>identity</code> is a Go library, not a managed SaaS. That choice is deliberate.
              </p>
            </div>
          </div>
          <div className="tradeoff">
            <div className="tradeoff__card tradeoff__card--gain">
              <h3>What you gain</h3>
              <ul className="prose-list mt-3">
                <li>Zero network hop for session checks, RBAC, and account operations.</li>
                <li>Full ownership of Postgres schemas, keys, audit trails, and RLS roles.</li>
                <li>Swap Valkey, Argon2id, HIBP, Gin, or OTel behind narrow Go ports.</li>
              </ul>
            </div>
            <div className="tradeoff__card tradeoff__card--accept">
              <h3>What you accept</h3>
              <ul className="prose-list mt-3">
                <li>You operate your own Postgres roles, migrations, and backup/rotation schedule.</li>
                <li>No built-in hosted admin UI — apps compose their own routes and views.</li>
                <li>Stateless JWTs remain valid until expiry plus leeway after revocation.</li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      <section className="section">
        <div className="container split-2">
          <div>
            <span className="pill pill--accent">Latest release — {data.latestTag}</span>
            <h2 className="mt-3">Additive-only SemVer and unified sessions</h2>
            <p className="muted mt-3">
              <code>{data.latestTag}</code> adds <code>mirror</code> options for dual scoped/unscoped OAuth 2.1
              validation, OAuth grant/consent revocation with device metadata, and unified <code>SessionKind</code>{' '}
              fields on <code>auth.Session</code>. The HTTP/Connect fakes (<code>fakehttp</code>,{' '}
              <code>fakeidentity</code>) moved to <code>go.ralva.dev/contracts</code>.
            </p>
            <div className="hero__actions">
              <AppLink className="button button--primary" href="/changelog">
                Read changelog
              </AppLink>
              <AppLink className="button button--secondary" href="/quickstart">
                Try in-memory tests
              </AppLink>
            </div>
          </div>
          <CodeBlock title="consumer_test.go — zero database required" code={TEST_SNIPPET} />
        </div>
      </section>
    </>
  );
}
