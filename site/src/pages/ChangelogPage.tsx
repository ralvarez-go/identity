export function ChangelogPage() {
  return (
    <div className="container doc-page">
      <div className="doc-header">
        <h1 className="doc-header__title">Changelog</h1>
        <p className="doc-header__desc">
          Follows Keep a Changelog and Semantic Versioning. Public API changes inside <code>v3</code> are strictly
          additive, and schema changes are forward-only goose migrations.
        </p>
      </div>

      <section className="doc-section">
        <div className="hero__meta">
          <h2>v3.15.0</h2>
          <span className="pill pill--accent">Latest</span>
          <span className="pill">2026-12-27</span>
        </div>
        <h3 className="mt-4">Added</h3>
        <ul className="prose-list mt-2">
          <li>
            <strong>
              <code>mirror</code>:
            </strong>{' '}
            <code>New</code> accepts options — <code>WithApplication(id, code)</code> scopes validation to an
            application and <code>WithOAuthAccessValidator</code> supplies the unscoped validator for OAuth 2.1 access
            tokens.
          </li>
          <li>
            <strong>
              <code>identitytest/fakeidentity</code> (moved to <code>contracts</code>):
            </strong>{' '}
            Added in <code>v3.15.0</code> as an in-process HTTP/Connect fake with accounts, scoped PATs, service
            callers, outages, and call counts; relocated to <code>go.ralva.dev/contracts</code> in commit{' '}
            <code>6f2f404</code>.
          </li>
          <li>
            <strong>
              <code>oauth</code>:
            </strong>{' '}
            Grant and consent lifecycle (<code>Grant</code>, <code>DeviceInfo</code>, <code>ConsentView</code>,{' '}
            <code>ListUserGrants</code>, <code>RevokeUserGrant</code>, <code>RevokeAllUserGrants</code>,{' '}
            <code>ListUserConsents</code>, <code>RevokeUserConsent</code>) with migration <code>002</code> adding
            session metadata.
          </li>
          <li>
            <strong>
              <code>auth</code>:
            </strong>{' '}
            <code>Session</code> carries <code>SessionKind</code> and OAuth grant metadata (<code>ApplicationID</code>,{' '}
            <code>ClientID</code>, <code>Resource</code>, <code>Scopes</code>) for unified session lists.
          </li>
        </ul>
      </section>

      <section className="doc-section">
        <div className="hero__meta">
          <h2>v3.11.0</h2>
          <span className="pill">2026-12-18</span>
        </div>
        <h3 className="mt-4">Added</h3>
        <ul className="prose-list mt-2">
          <li>
            <strong>
              <code>oauth</code>:
            </strong>{' '}
            RFC 7009 refresh-token family revocation (<code>PathRevoke</code>, <code>Metadata.RevocationEndpoint</code>,{' '}
            <code>Service.Revoke</code>) across <code>oauth/memory</code> and <code>oauth/postgres</code>.
          </li>
          <li>
            <strong>
              <code>oauth</code>:
            </strong>{' '}
            <code>ScopeAPI</code> (<code>"api"</code>) constant alongside <code>ScopeMCP*</code> and{' '}
            <code>ScopeOfflineAccess</code>.
          </li>
          <li>
            <strong>
              <code>auth/jwt</code>:
            </strong>{' '}
            <code>IsCompactJWT</code> helper and native validation of <code>client_id</code>-less OAuth 2.1 access
            tokens when <code>aud</code> matches.
          </li>
        </ul>
      </section>

      <div className="callout mt-6">
        <strong className="callout__title">Release policy</strong>
        <p className="callout__body">
          Full historical release notes live in <code>CHANGELOG.md</code> at the repository root. Tags are cut with{' '}
          <code>task tag VERSION=x.y.z</code> after checking <code>git diff &lt;prev-tag&gt;</code> for additive
          compatibility.
        </p>
      </div>
    </div>
  );
}
