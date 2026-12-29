import { data } from '../data/data';

export function ApiPage() {
  return (
    <div className="container doc-page doc-layout">
      <aside className="doc-toc" aria-label="API sections">
        <div className="doc-toc__title">Packages</div>
        <ul className="doc-toc__list">
          <li>
            <a className="doc-toc__link" href="#root">
              identity (root)
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#deps">
              identity.Deps
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#options">
              Functional options
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#methods">
              Service methods
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#imports">
              Import paths
            </a>
          </li>
        </ul>
      </aside>

      <article className="doc-main">
        <div className="doc-header">
          <h1 className="doc-header__title">API Reference</h1>
          <p className="doc-header__desc">
            Symbol index for <code>{data.modulePath}</code> (<code>{data.latestTag}</code>, Go{' '}
            <code>{data.goVersion}</code>), sourced directly from the exported Go signatures.
          </p>
        </div>

        <section className="doc-section" id="root">
          <h2 className="doc-section__title">Root package</h2>
          <div className="table-wrap mt-3">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Symbol</th>
                  <th>Role</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    <code>func New(d Deps, opts ...Option) (*Service, error)</code>
                  </td>
                  <td>Builds the application service and returns an error naming the first nil required dependency.</td>
                </tr>
                <tr>
                  <td>
                    <code>type Deps struct</code>
                  </td>
                  <td>
                    All required and optional ports handed to <code>New</code> at startup.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>type Config struct</code>
                  </td>
                  <td>
                    Holds <code>Auth</code>, <code>AuthExtensions</code>, <code>PATs</code>, <code>PATPrefix</code>,{' '}
                    <code>PATMaxTTL</code>, <code>ProtectLastAdmin</code>, <code>AsyncMail</code>,{' '}
                    <code>FreshSessionAge</code>, and page caps.
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="doc-section" id="deps">
          <h2 className="doc-section__title">identity.Deps fields</h2>
          <div className="table-wrap mt-3">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Field</th>
                  <th>Type</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    <code>Users</code>
                  </td>
                  <td>
                    <code>user.Accounts</code>
                  </td>
                  <td>
                    Required. Usually <code>user.NewService(userpg.NewStore(pool))</code>.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>Store</code>
                  </td>
                  <td>
                    <code>AuthStore</code>
                  </td>
                  <td>
                    Required. <code>authpg.NewStore(pool)</code> satisfies all eight auth store ports.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>Accounts</code>
                  </td>
                  <td>
                    <code>auth.AccountStore</code>
                  </td>
                  <td>
                    Optional linked-account store; defaults to <code>Store</code> when supported.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>PermCache</code> / <code>PreAuth</code>
                  </td>
                  <td>
                    <code>auth.PermCachePort</code> / <code>auth.PreAuthStore</code>
                  </td>
                  <td>
                    Required. Backed by <code>auth/valkey</code> or <code>auth/memory</code>.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>Issuer</code>
                  </td>
                  <td>
                    <code>auth.TokenIssuer</code>
                  </td>
                  <td>
                    Required. HS256 or EdDSA/JWKS via <code>auth/jwt</code>.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>Hasher</code>
                  </td>
                  <td>
                    <code>auth.PasswordHasher</code>
                  </td>
                  <td>
                    Required. Recommended default: <code>argon2id.New</code>.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>Limiter</code>
                  </td>
                  <td>
                    <code>auth.AttemptLimiter</code>
                  </td>
                  <td>
                    Required. Per-<code>email|ip</code> lockout counter.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>TOTP</code> / <code>WebAuthn</code> / <code>Mailer</code>
                  </td>
                  <td>Ports</td>
                  <td>
                    Required. <code>auth/totp</code>, <code>auth/webauthn</code>, <code>go.ralva.dev/lib/email</code>.
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>Entry</code> / <code>SessionScope</code>
                  </td>
                  <td>
                    <code>auth.EntryChecker</code> / <code>auth.SessionScope</code>
                  </td>
                  <td>
                    Optional multi-pool membership gate and session policy (satisfied by <code>org.Service</code>).
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>PATScope</code> / <code>Transactor</code>
                  </td>
                  <td>
                    <code>PATScopePolicy</code> / <code>Transactor</code>
                  </td>
                  <td>
                    Optional PAT scoping and ADR 0006 transaction port (required by <code>WithEvents</code>).
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="doc-section" id="options">
          <h2 className="doc-section__title">Functional options</h2>
          <ul className="prose-list mt-3">
            <li>
              <code>With(fn)</code> — mutates <code>Config</code> before wiring.
            </li>
            <li>
              <code>WithPasswordPolicy(policies...)</code> — plugs in <code>hibp.New</code> and{' '}
              <code>denylist.New</code>.
            </li>
            <li>
              <code>WithFlowLimit(flow, limiter)</code> — per-address rate limits before account lookup.
            </li>
            <li>
              <code>WithStepUp(StepUpConfig)</code> — cross-IP CAPTCHA challenge after failed attempts.
            </li>
            <li>
              <code>WithEmailSignIn(EmailSignInConfig)</code> — enables magic link and email-code sign-in.
            </li>
            <li>
              <code>WithOAuth(OAuthConfig)</code> — enables external OIDC relying-party login and linking.
            </li>
            <li>
              <code>WithImpersonationTTL(d)</code> / <code>WithImpersonationPolicy(fn)</code> — controls RFC 8693{' '}
              <code>act</code> tokens.
            </li>
            <li>
              <code>WithObserver(Observer)</code> — typed, PII-free telemetry hooks (pair with <code>otel</code>).
            </li>
            <li>
              <code>WithBefore*/WithAfter*</code> — lifecycle hooks around register, login, reset password, delete,
              suspend, and impersonation.
            </li>
          </ul>
        </section>

        <section className="doc-section" id="methods">
          <h2 className="doc-section__title">Key *Service methods</h2>
          <div className="table-wrap mt-3">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Group</th>
                  <th>Methods</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>Auth &amp; sessions</td>
                  <td>
                    <code>Login</code>, <code>LoginWithChallenge</code>, <code>CompleteTwoFA</code>,{' '}
                    <code>ValidateAccessToken</code>, <code>RefreshToken</code>, <code>Logout</code>,{' '}
                    <code>LogoutAll</code>, <code>ListSessions</code>, <code>RevokeSession</code>,{' '}
                    <code>GetUserPermissions</code>
                  </td>
                </tr>
                <tr>
                  <td>Account lifecycle</td>
                  <td>
                    <code>ChangePassword</code>, <code>RequestEmailChangeFresh</code>, <code>ConfirmEmailChange</code>,{' '}
                    <code>SuspendAccount</code>, <code>SuspendAccountFor</code>, <code>ReactivateAccount</code>,{' '}
                    <code>ReactivateExpired</code>, <code>DeleteAccountFresh</code>
                  </td>
                </tr>
                <tr>
                  <td>Bootstrap &amp; admin</td>
                  <td>
                    <code>EnsureAdmin</code>, <code>EnsureRootAdmin</code>, <code>Impersonate</code>,{' '}
                    <code>EndImpersonation</code>, <code>PasswordHashReport</code>
                  </td>
                </tr>
                <tr>
                  <td>Optional flows</td>
                  <td>
                    <code>RequestMagicLink</code>, <code>FinishMagicLink</code>, <code>RequestEmailCode</code>,{' '}
                    <code>FinishEmailCode</code>, <code>BeginOAuth</code>, <code>FinishOAuth</code>,{' '}
                    <code>BeginOAuthLink</code>, <code>LinkedAccounts</code>, <code>UnlinkAccount</code>,{' '}
                    <code>CreatePAT</code>, <code>AuthenticatePAT</code>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="doc-section" id="imports">
          <h2 className="doc-section__title">Verified import paths</h2>
          <div className="table-wrap mt-3">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Import path</th>
                  <th>Primary exports</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3</code>
                  </td>
                  <td>
                    <code>New</code>, <code>Service</code>, <code>Deps</code>, <code>Config</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3/migrate</code>
                  </td>
                  <td>
                    <code>Up</code>, <code>Status</code>, <code>Slice</code>, <code>ErrMissingSlice</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3/auth/jwt</code>
                  </td>
                  <td>
                    <code>NewChecked</code>, <code>KeyedIssuer</code>, <code>Verifier</code>, <code>JWKSClient</code>,{' '}
                    <code>IsCompactJWT</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3/auth/argon2id</code>
                  </td>
                  <td>
                    <code>New</code>, <code>Config</code> (default v3 password hasher)
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3/auth/postgres</code>
                  </td>
                  <td>
                    <code>NewStore</code>, <code>NewThrottle</code>, <code>WithRowLevelSecurity</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3/user/postgres</code>
                  </td>
                  <td>
                    <code>NewStore</code>, <code>WithRowLevelSecurity</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3/scope</code>
                  </td>
                  <td>
                    <code>WithPool</code>, tenant/application context helpers
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/v3/tokenhash</code>
                  </td>
                  <td>
                    <code>Sum</code>
                  </td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/gin</code>
                  </td>
                  <td>Cookie auth, CSRF, trusted proxies, split-cookie helpers</td>
                </tr>
                <tr>
                  <td>
                    <code>go.ralva.dev/identity/otel</code>
                  </td>
                  <td>OpenTelemetry observer adapter</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </article>
    </div>
  );
}
