import { CodeBlock } from '../components/CodeBlock';
import { data } from '../data/data';

const INSTALL_CMD = `go get ${data.modulePath}
# Optional companion modules:
go get go.ralva.dev/identity/gin
go get go.ralva.dev/identity/otel`;

const MIGRATE_CODE = `// Core schema only:
if err := migrate.Up(ctx, db); err != nil {
    return err
}

// Or core + optional slices in dependency order:
org := migrate.Slice{Name: "org", FS: orgMigrationsFS}
if err := migrate.Up(ctx, db, org); err != nil {
    return err // migrate.ErrMissingSlice if a prerequisite is omitted
}`;

const WIRE_CODE = `webAuthn, err := authwebauthn.New(authwebauthn.Config{
    RPID:          "example.com",
    RPDisplayName: "Example",
    RPOrigins:     []string{"https://example.com"},
})
issuer, err := authjwt.NewChecked(authjwt.Config{ // rejects secret < 32 bytes
    Secret:     jwtSecret,
    AccessTTL:  15 * time.Minute,
    RefreshTTL: 30 * 24 * time.Hour,
})

svc, err := identity.New(identity.Deps{
    Users:     user.NewService(userpg.NewStore(pool)),
    Store:     authpg.NewStore(pool), // satisfies all 8 auth store ports
    PermCache: authvalkey.NewPermCache(vk),
    PreAuth:   authvalkey.NewPreAuth(vk),
    Issuer:    issuer,
    Hasher:    argon2id.New(argon2id.Config{}),
    Limiter:   authvalkey.NewThrottle(vk, 10, 15*time.Minute),
    TOTP:      authtotp.New(),
    WebAuthn:  webAuthn,
    Mailer:    mailer,
    Config: identity.Config{
        Auth: auth.Config{
            PreAuthTTL:     5 * time.Minute,
            PermCacheTTL:   time.Minute,
            PasswordMinLen: 12,
        },
    },
})`;

const OPTS_CODE = `deps.Config.PATs = patpg.NewStore(pool)
deps.Config.PATPrefix = "myapp_" // defaults to "pat_"

svc, err := identity.New(
    deps,
    identity.WithPasswordPolicy(hibp.New(hibp.Config{})),
    identity.WithEmailSignIn(identity.EmailSignInConfig{
        MagicLink: true,
        EmailCode: true,
    }),
    identity.WithFlowLimit(identity.FlowMagicLink, perAddressLimiter),
)`;

const TEST_CODE = `svc := identitytest.NewTestService(t)
u := identitytest.CreateUser(t, svc, "ada@example.com", "long unique passphrase")
pair := identitytest.LoginAs(t, svc, u)
claims, err := svc.ValidateAccessToken(t.Context(), pair.AccessToken)`;

export function QuickstartPage() {
  return (
    <div className="container doc-page doc-layout">
      <aside className="doc-toc" aria-label="Steps">
        <div className="doc-toc__title">Steps</div>
        <ul className="doc-toc__list">
          <li>
            <a className="doc-toc__link" href="#step-1">
              1. Install module
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#step-2">
              2. Migrate schema
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#step-3">
              3. Wire identity.New
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#step-4">
              4. Optional flows
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#step-5">
              5. Test without DB
            </a>
          </li>
        </ul>
      </aside>

      <article className="doc-main">
        <div className="doc-header">
          <h1 className="doc-header__title">Quickstart</h1>
          <p className="doc-header__desc">
            Wire <code>{data.modulePath}</code> (<code>{data.latestTag}</code>, Go <code>{data.goVersion}</code>) into a
            service in five steps. Examples assume you hold a <code>*pgxpool.Pool</code>, <code>valkey.Client</code>,
            and <code>email.Mailer</code>.
          </p>
        </div>

        <div className="steps">
          <section className="step-card" id="step-1">
            <div className="step-card__head">
              <span className="step-card__num">1</span>
              <h2>Install module and companion adapters</h2>
            </div>
            <p className="doc-section__body">
              Add the core module. Add the Gin or OpenTelemetry adapters only if your service exposes HTTP cookies or
              OTel instrumentation.
            </p>
            <CodeBlock title="terminal" code={INSTALL_CMD} />
          </section>

          <section className="step-card" id="step-2">
            <div className="step-card__head">
              <span className="step-card__num">2</span>
              <h2>Apply the core schema (and optional slices)</h2>
            </div>
            <p className="doc-section__body">
              Run embedded goose migrations before serving traffic. Each optional slice maintains its own version table
              and verifies prerequisites before executing SQL.
            </p>
            <CodeBlock title="migrate.go" code={MIGRATE_CODE} />
          </section>

          <section className="step-card" id="step-3">
            <div className="step-card__head">
              <span className="step-card__num">3</span>
              <h2>Wire adapters into identity.New</h2>
            </div>
            <p className="doc-section__body">
              <code>identity.New</code> returns an error naming the first nil dependency instead of panicking at request
              time. Argon2id is the recommended v3 default hasher and transparently verifies and rehashes legacy bcrypt
              hashes.
            </p>
            <CodeBlock title="bootstrap.go" code={WIRE_CODE} />
            <div className="callout">
              <strong className="callout__title">Pass raw refresh tokens to session endpoints</strong>
              <p className="callout__body">
                <code>svc.ListSessions(ctx, userID, rawRefresh)</code> expects the caller's raw cookie value, never a
                stored hash. <code>ChangePassword</code> keeps the current session alive while revoking the rest.
              </p>
            </div>
          </section>

          <section className="step-card" id="step-4">
            <div className="step-card__head">
              <span className="step-card__num">4</span>
              <h2>Enable optional flows as needed</h2>
            </div>
            <p className="doc-section__body">
              Everything defaults off. Pass functional options after <code>Deps</code> to opt in to PATs, magic links,
              external OIDC sign-in, breach checks, or step-up challenges.
            </p>
            <CodeBlock title="options.go" code={OPTS_CODE} />
          </section>

          <section className="step-card" id="step-5">
            <div className="step-card__head">
              <span className="step-card__num">5</span>
              <h2>Test without a database</h2>
            </div>
            <p className="doc-section__body">
              Every multi-adapter slice ships a <code>storetest</code> conformance suite. Consumer tests use{' '}
              <code>identitytest</code> (in-memory). HTTP/Connect fakes (<code>fakehttp</code>,{' '}
              <code>fakeidentity</code>) moved to <code>go.ralva.dev/contracts</code> in <code>6f2f404</code>.
            </p>
            <CodeBlock title="app_test.go" code={TEST_CODE} />
          </section>
        </div>
      </article>
    </div>
  );
}
