import { MigrateSlicesDiagram, TenantRlsDiagram } from '../components/Diagrams';
import { IsoStack } from '../components/IsoStack';
import { data } from '../data/data';
import { AppLink } from '../lib/router';

export function ConceptsPage() {
  return (
    <div className="container doc-page doc-layout">
      <aside className="doc-toc" aria-label="On this page">
        <div className="doc-toc__title">On this page</div>
        <ul className="doc-toc__list">
          <li>
            <a className="doc-toc__link" href="#packaging">
              Packaging over topology
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#hexagonal">
              Ports and adapters
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#slices">
              Vertical slices
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#rls">
              Scope and Postgres RLS
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#multi-tenancy">
              Multi-tenancy
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#migrations">
              Slice migrations
            </a>
          </li>
        </ul>
      </aside>

      <article className="doc-main">
        <div className="doc-header">
          <h1 className="doc-header__title">Concepts</h1>
          <p className="doc-header__desc">
            Architectural boundaries of <code>{data.modulePath}</code>: one bounded context owning who a user is and how
            they prove it, designed to run in-process without framework or vendor lock-in.
          </p>
        </div>

        <section className="doc-section" id="packaging">
          <h2 className="doc-section__title">Packaging over topology</h2>
          <p className="doc-section__body">
            Code reuse is treated as a packaging problem, not a topology problem. Consuming services import{' '}
            <code>identity</code> directly as a Go module rather than paying a network hop for every permission or
            session check.
          </p>
          <div className="callout mt-4">
            <strong className="callout__title">Explicit boundaries</strong>
            <p className="callout__body">
              <code>identity</code> is not a hosted IdP or SaaS, not a standalone deployable service (
              <code>connect-auth</code> is a separate consumer), not a UI kit or auth proxy, and not locked to any HTTP
              framework — <code>gin</code> is simply one adapter.
            </p>
          </div>
        </section>

        <section className="doc-section" id="hexagonal">
          <h2 className="doc-section__title">Ports and adapters (hexagonal)</h2>
          <p className="doc-section__body">
            Every domain package defines narrow Go interfaces (ports) speaking in plain, serializable data. Concrete
            infrastructure lives in sibling adapter packages named for the technology they wrap.
          </p>
          <div className="mt-4">
            <IsoStack />
          </div>
          <p className="doc-section__body mt-3">
            Want to orbit the full dependency graph, adapter ring, companion integrations, and animated request flows?{' '}
            <AppLink href="/#architecture">Open the interactive 3D architecture explorer</AppLink>.
          </p>
          <div className="table-wrap mt-4">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rank</th>
                  <th>Packages</th>
                  <th>Allowed imports</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td className="mono">0</td>
                  <td>
                    <code>tokenhash</code>, embedded <code>migrations</code>
                  </td>
                  <td>Leaves only. Zero slice, root, or adapter imports.</td>
                </tr>
                <tr>
                  <td className="mono">1</td>
                  <td>
                    <code>user</code>, <code>auth</code>, <code>pat</code>, <code>org</code>,{' '}
                    <code>serviceaccount</code>, <code>oauth</code>
                  </td>
                  <td>
                    Domain models and ports. No database drivers, no <code>net/http</code>, no crypto libraries.
                  </td>
                </tr>
                <tr>
                  <td className="mono">2</td>
                  <td>
                    <code>package identity</code> (module root)
                  </td>
                  <td>
                    Cross-slice orchestration (<code>identity.New</code>). Imports no concrete adapter.
                  </td>
                </tr>
                <tr>
                  <td className="mono">3</td>
                  <td>
                    Adapters (<code>auth/postgres</code>, <code>auth/valkey</code>, <code>auth/jwt</code>, ...)
                  </td>
                  <td>Stay inside their own slice and implement its ports.</td>
                </tr>
                <tr>
                  <td className="mono">5</td>
                  <td>
                    <code>identitytest</code>
                  </td>
                  <td>
                    Test support only. Production packages may never import it. (HTTP fakes live in{' '}
                    <code>contracts</code>.)
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="doc-section" id="slices">
          <h2 className="doc-section__title">Vertical slices</h2>
          <p className="doc-section__body">
            Each slice owns its entities, ports, adapters, and conformance tests. Extracting any slice into its own
            repository is a folder move rather than a refactor.
          </p>
          <div className="table-wrap mt-4">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Slice</th>
                  <th>Responsibility</th>
                </tr>
              </thead>
              <tbody>
                <tr id="user">
                  <td>
                    <code>user</code>
                  </td>
                  <td>
                    User entity, normalized email value object, lifecycle (<code>pending</code>, <code>active</code>,{' '}
                    <code>suspended</code>, <code>deleted</code>), and timed suspensions.
                  </td>
                </tr>
                <tr id="auth">
                  <td>
                    <code>auth</code>
                  </td>
                  <td>
                    Token lifecycle, sessions, TOTP/2FA, WebAuthn passkeys, RBAC, password policy, lockout, step-up
                    challenges, and impersonation.
                  </td>
                </tr>
                <tr id="org">
                  <td>
                    <code>org</code>
                  </td>
                  <td>
                    Tenants above pools (ADR 0009), applications (OIDC clients/audiences), host map, invite-only
                    memberships, quotas, platform audit, and pool suspension.
                  </td>
                </tr>
                <tr id="serviceaccount">
                  <td>
                    <code>serviceaccount</code>
                  </td>
                  <td>
                    Application backend machine credentials: client ID/secret issuance, rotation, prefix maintenance,
                    and revocation.
                  </td>
                </tr>
                <tr id="scope">
                  <td>
                    <code>scope</code>
                  </td>
                  <td>
                    Carries pool, tenant, and application on <code>context.Context</code>, feeding Postgres row-level
                    security policies (<code>app.pool_id</code>, <code>app.tenant_id</code>).
                  </td>
                </tr>
                <tr id="oauth">
                  <td>
                    <code>oauth</code>
                  </td>
                  <td>
                    MCP-facing OAuth 2.1 authorization server: PKCE S256, CIMD, RFC 8707 resource binding, rotating
                    refresh tokens, RFC 7009 revocation, grants, and consents.
                  </td>
                </tr>
                <tr id="pat">
                  <td>
                    <code>pat</code>
                  </td>
                  <td>
                    Personal Access Tokens: long-lived Bearer credentials resolving to the same <code>auth.Claims</code>{' '}
                    as a session cookie.
                  </td>
                </tr>
                <tr id="migrate">
                  <td>
                    <code>migrate</code>
                  </td>
                  <td>
                    Embedded goose migrations for core plus optional slice schemas, each tracked in its own version
                    table.
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="doc-section" id="rls">
          <h2 className="doc-section__title">Scope and Postgres row-level security</h2>
          <p className="doc-section__body">
            With RLS enabled via <code>rls.Enable()</code>, every tenant table runs both <code>ENABLE</code> and{' '}
            <code>FORCE ROW LEVEL SECURITY</code>. The application role must not own the tables and must not have{' '}
            <code>BYPASSRLS</code>.
          </p>
          <p className="doc-section__body">
            Before each store query, the Postgres adapter writes <code>app.pool_id</code> with{' '}
            <code>set_config(..., true)</code> — transaction-local so pooled connections never leak tenant state across
            requests. Outside an explicit transaction, the setting and query travel in one batch round trip via{' '}
            <code>pgkit.ContextDB</code>.
          </p>
          <div className="mt-4">
            <TenantRlsDiagram />
          </div>
        </section>

        <section className="doc-section" id="multi-tenancy">
          <h2 className="doc-section__title">Multi-tenancy: tenants, pools, applications</h2>
          <ul className="prose-list mt-3">
            <li>
              <strong>Edge resolution:</strong> The deployment maps <code>host → application</code>. That application
              row supplies both pool and code for the context.
            </li>
            <li>
              <strong>Tenant is not a token claim:</strong> A token names its pool and application; the tenant comes
              from the pool row.
            </li>
            <li>
              <strong>Root tenant protection:</strong> <code>RootTenantID</code>, <code>RootPool</code>, and{' '}
              <code>RootApp</code> cannot be deleted or suspended and are exempt from quotas.
            </li>
            <li>
              <strong>Pool suspension:</strong> Guarded by Postgres triggers requiring <code>BYPASSRLS</code> (
              <code>ErrPlatformRoleRequired</code>).
            </li>
          </ul>
        </section>

        <section className="doc-section" id="migrations">
          <h2 className="doc-section__title">Opt-in slice migrations</h2>
          <p className="doc-section__body">
            Core tables live in <code>identity_schema_version</code>. Optional slices declare a{' '}
            <code>migrate.Slice</code> with embedded goose files, their own version table, and prerequisites in{' '}
            <code>After</code>. Omitting a required prerequisite returns <code>migrate.ErrMissingSlice</code> before any
            SQL executes.
          </p>
          <div className="mt-4">
            <MigrateSlicesDiagram />
          </div>
        </section>
      </article>
    </div>
  );
}
