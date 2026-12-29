export function CliPage() {
  return (
    <div className="container doc-page">
      <div className="doc-header">
        <h1 className="doc-header__title">CLI Reference</h1>
        <p className="doc-header__desc">
          The Cobra command tree in <code>cmd/identity</code> and <code>internal/cli</code> handles schema migrations,
          deployment checks, key generation, rotation, resealing, service account maintenance, and audits.
        </p>
      </div>

      <div className="callout callout--warn">
        <strong className="callout__title">Root-admin bootstrap is not a CLI command (ADR 0010)</strong>
        <p className="callout__body">
          Seeding the root administrator needs a fully wired service, so each deployment calls{' '}
          <code>identity.Service.EnsureRootAdmin</code> at start-up instead of invoking a CLI subcommand.
        </p>
      </div>

      <section className="doc-section mt-6">
        <h2 className="doc-section__title">Persistent flags</h2>
        <div className="table-wrap mt-3">
          <table className="data-table">
            <thead>
              <tr>
                <th>Flag</th>
                <th>Env default</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <code>--dsn</code>
                </td>
                <td>
                  <code>$IDENTITY_DSN</code>
                </td>
                <td>
                  Postgres connection string (omit inline password and use <code>PGPASSFILE</code>).
                </td>
              </tr>
              <tr>
                <td>
                  <code>--slice name=dir</code>
                </td>
                <td>—</td>
                <td>Repeatable optional schema slice directory holding goose migration files.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="doc-section">
        <h2 className="doc-section__title">Command tree</h2>
        <div className="table-wrap mt-3">
          <table className="data-table">
            <thead>
              <tr>
                <th>Command</th>
                <th>Subcommands</th>
                <th>Purpose</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <code>identity migrate</code>
                </td>
                <td>
                  <code>up</code>, <code>status</code>, <code>down</code>
                </td>
                <td>Apply, inspect, or roll back core and slice goose migrations.</td>
              </tr>
              <tr>
                <td>
                  <code>identity keys</code>
                </td>
                <td>
                  <code>generate jwt|secretbox|pepper</code>
                </td>
                <td>Generate cryptographically random deployment keys written safely to files.</td>
              </tr>
              <tr>
                <td>
                  <code>identity crypto</code>
                </td>
                <td>
                  <code>status</code>, <code>reseal</code>, <code>preflight</code>,{' '}
                  <code>rotate init|publish|activate</code>
                </td>
                <td>
                  Inspect active keyring versions, verify rollout readiness, execute staged rotations, and reseal stored
                  TOTP secrets.
                </td>
              </tr>
              <tr>
                <td>
                  <code>identity validate</code>
                </td>
                <td>
                  <code>--multi-pool</code>
                </td>
                <td>
                  Verify database role isolation, <code>FORCE ROW LEVEL SECURITY</code>, and deployment invariants
                  before serving traffic.
                </td>
              </tr>
              <tr>
                <td>
                  <code>identity service-accounts</code>
                </td>
                <td>
                  <code>prefix</code>
                </td>
                <td>Maintain service account client ID prefixes across the machine-credentials slice.</td>
              </tr>
              <tr>
                <td>
                  <code>identity audit</code>
                </td>
                <td>Dynamic audit subcommands</td>
                <td>Inspect append-only audit trails across the configured scope.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
