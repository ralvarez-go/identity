import { BoundaryConsole } from '../components/BoundaryConsole';
import { BrandMark } from '../components/BrandMark';
import { CliTerminal } from '../components/CliTerminal';
import { CodeBlock, InstallBar } from '../components/CodeBlock';
import { CryptoIsolationVisual, PqcAgilityVisual, RlsToggleVisual } from '../components/DefenseVisuals';
import { HeroLattice } from '../components/HeroLattice';
import { IdentityScene } from '../components/IdentityScene';
import { PrincipleGlyph } from '../components/PrincipleGlyphs';
import { SliceMotif } from '../components/SliceMotif';
import { GUIDES, SLICES } from '../data/content';
import { data } from '../data/data';
import { CORE_PRINCIPLES } from '../data/visuals';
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
        <div className="hero__backdrop" aria-hidden="true" />
        <div className="container hero__grid">
          <div className="hero__copy">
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
              <AppLink className="button button--secondary" href="#architecture">
                Explore in 3D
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

          <HeroLattice
            sliceCount={data.archSliceCount}
            migrationCount={data.coreMigrationCount}
            cryptoHomeCount={data.cryptoHomeCount}
          />
        </div>
      </section>

      <section className="section--tight">
        <div className="container">
          <h2 className="sr-only">Core architectural principles</h2>
          <div className="ledger">
            {CORE_PRINCIPLES.map((principle) => (
              <div key={principle.id} className="ledger__item">
                <PrincipleGlyph id={principle.id} />
                <h3>{principle.title}</h3>
                <p>
                  {principle.body}
                  {principle.code && (
                    <>
                      {' '}
                      <code>{principle.code}</code> {principle.bodyAfter}
                    </>
                  )}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="section section--sunken" id="architecture">
        <div className="container">
          <div className="section-head">
            <div>
              <h2>Architecture in 3D</h2>
              <p className="section-head__desc">
                Orbit the <code>lattice-gate</code> core to inspect vertical slices, swappable adapters, companion
                integrations, and live token journeys. Hover any node to trace its connections, or drag to tilt the
                view.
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
                <SliceMotif name={slice.name} />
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
                Security properties live at the compiler, database, and runtime boundary — measured directly from this
                repository on every build.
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
                designated packages. The {data.cryptoExceptionCount} legacy exceptions may only shrink.
              </p>
              <CryptoIsolationVisual homeCount={data.cryptoHomeCount} exceptionCount={data.cryptoExceptionCount} />
            </div>
            <div className="pillar">
              <div className="pillar__metric">4,096 B</div>
              <h3>Post-quantum agility</h3>
              <p className="pillar__desc">
                Keyring-versioned TOTP secrets, peppered backup codes, and ADR 0013 split-cookie ML-DSA-65 tokens keep
                algorithms replaceable without session stores.
              </p>
              <PqcAgilityVisual />
            </div>
            <div className="pillar">
              <div className="pillar__metric">2 roles</div>
              <h3>Database-level isolation</h3>
              <p className="pillar__desc">
                <code>FORCE ROW LEVEL SECURITY</code> hides every row when <code>app.pool_id</code> is unset. Toggle the
                session variable below to see the policy in action.
              </p>
              <RlsToggleVisual />
            </div>
          </div>
        </div>
      </section>

      <section className="section" id="inspect">
        <div className="container split-2 split-2--asym">
          <div className="inspect-intro">
            <h2>Inspect the boundary, live</h2>
            <p className="lede mt-3">
              Click any package to verify what it may import, compare Ed25519 against post-quantum ML-DSA-65 cookie
              budgets, or see the single <code>identity.New</code> wiring call.
            </p>
            <div className="inspect-highlights mt-4">
              <div className="inspect-highlight">
                <span className="inspect-highlight__mark" aria-hidden="true" />
                <div>
                  <strong>Inward-only import gate</strong>
                  <p className="muted small">
                    Adapters satisfy narrow ports; slices never import Postgres, Valkey, Gin, or crypto SDKs.
                  </p>
                </div>
              </div>
              <div className="inspect-highlight">
                <span className="inspect-highlight__mark inspect-highlight__mark--warn" aria-hidden="true" />
                <div>
                  <strong>Zero silent truncation</strong>
                  <p className="muted small">
                    Oversized ML-DSA-65 cookies split automatically into <code>name</code> and <code>name.1</code>.
                  </p>
                </div>
              </div>
            </div>
            <div className="hero__actions">
              <AppLink className="button button--secondary" href="/concepts">
                Read concepts
              </AppLink>
              <AppLink className="button button--ghost" href="/security">
                Security details
              </AppLink>
            </div>
          </div>

          <BoundaryConsole />
        </div>
      </section>

      <section className="section section--sunken">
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

      <section className="section">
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

      <section className="section section--sunken">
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
