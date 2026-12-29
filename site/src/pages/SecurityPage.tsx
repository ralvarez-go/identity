import { MlDsaRuler } from '../components/MlDsaRuler';
import { data } from '../data/data';

export function SecurityPage() {
  return (
    <div className="container doc-page doc-layout">
      <aside className="doc-toc" aria-label="Posture pillars">
        <div className="doc-toc__title">Posture pillars</div>
        <ul className="doc-toc__list">
          <li>
            <a className="doc-toc__link" href="#pqc">
              Post-quantum agility
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#cookies">
              ML-DSA split cookies
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#jwt">
              JWT and sessions
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#credentials">
              Credential hardening
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#rls">
              Database isolation
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#gates">
              Architecture gates
            </a>
          </li>
          <li>
            <a className="doc-toc__link" href="#limits">
              Known limitations
            </a>
          </li>
        </ul>
      </aside>

      <article className="doc-main">
        <div className="doc-header">
          <h1 className="doc-header__title">Security &amp; Crypto Posture</h1>
          <p className="doc-header__desc">
            Cryptographic agility, credential hygiene, and tenant isolation enforced at the compiler, database, and
            runtime boundary — grounded in ADRs 0012 and 0013 and tested on every CI run.
          </p>
        </div>

        <section className="doc-section" id="pqc">
          <h2 className="doc-section__title">Post-quantum crypto agility (ADR 0012)</h2>
          <p className="doc-section__body">
            Rather than hard-coding algorithms into exported types, <code>identity</code> separates scheme choices
            behind replaceable adapters and versioned encodings:
          </p>
          <ul className="prose-list mt-3">
            <li>
              <strong>Keyring-versioned TOTP secrets:</strong> <code>totp.NewKeyringSecretBox</code> writes{' '}
              <code>enc:v&lt;N&gt;:</code> values, reads active versions, and reseals via{' '}
              <code>identity crypto reseal</code>. Retired versions fail closed with{' '}
              <code>auth.ErrUnknownKeyVersion</code>.
            </li>
            <li>
              <strong>Rotated backup-code peppers:</strong> <code>BackupCodePeppers</code> stores new codes as{' '}
              <code>h3:v&lt;N&gt;:</code> HMAC-SHA256 digests while keeping <code>h2:</code> and legacy hashes readable
              until regenerated.
            </li>
            <li>
              <strong>Staged rollouts:</strong> Upgrade verifiers first, switch issuers second, wait out live token
              lifetimes, then remove retired algorithms from allow-lists and JWKS.
            </li>
          </ul>
        </section>

        <section className="doc-section" id="cookies">
          <h2 className="doc-section__title">ML-DSA-65 split cookies (ADR 0013)</h2>
          <div className="panel mt-4">
            <MlDsaRuler />
          </div>
          <p className="doc-section__body mt-4">
            The first cookie retains the existing name and the second appends <code>.1</code>. Writing a single-part
            token or clearing the session expires <code>.1</code> automatically; missing or stale halves fail signature
            verification, and tokens exceeding two cookies error instead of silently truncating.
          </p>
        </section>

        <section className="doc-section" id="jwt">
          <h2 className="doc-section__title">JWT and session hygiene</h2>
          <ul className="prose-list mt-3">
            <li>
              <strong>Key length guard:</strong> <code>authjwt.NewChecked</code> rejects HS256 secrets under 32 bytes.
              EdDSA issuers publish JWKS for verify-only <code>Verifier</code> and <code>JWKSClient</code> consumers.
            </li>
            <li>
              <strong>Bearer digests:</strong> <code>tokenhash.Sum</code> stores digests of refresh tokens and PATs
              instead of raw secrets.
            </li>
            <li>
              <strong>Fresh-session authorization:</strong> <code>DisableTOTPFresh</code>,{' '}
              <code>DeleteAccountFresh</code>, and <code>RequestEmailChangeFresh</code> enforce <code>auth_time</code>{' '}
              age (default 15 min) and return <code>auth.ErrStaleSession</code> when expired.
            </li>
            <li>
              <strong>Impersonation containment:</strong> <code>Impersonate</code> emits an access token carrying RFC
              8693 <code>act</code> claims with no refresh token and is rejected on credential routes by{' '}
              <code>identitygin.RejectImpersonation</code>.
            </li>
          </ul>
        </section>

        <section className="doc-section" id="credentials">
          <h2 className="doc-section__title">Password and credential hardening</h2>
          <ul className="prose-list mt-3">
            <li>
              <strong>Argon2id default:</strong> 19 MiB memory, 2 passes, 1 lane, PHC format, up to 1,024-byte
              passwords, bounded concurrency via <code>MaxConcurrent</code>.
            </li>
            <li>
              <strong>Breach and identity checks:</strong> <code>hibp.New</code> queries the k-anonymity range API
              (5-character SHA-1 prefix only).
            </li>
            <li>
              <strong>Per-email + IP lockout &amp; step-up:</strong> Failed logins count per <code>email|ip</code>;{' '}
              <code>WithStepUp</code> enforces a <code>ChallengeVerifier</code> across client IPs after 5 wrong
              passwords (428 in <code>identitygin</code>).
            </li>
            <li>
              <strong>WebAuthn ceremonies:</strong> Enable <code>RequireCeremonyStore</code> with a server-held{' '}
              <code>CeremonyStore</code> (or HMAC-signed <code>CeremonySigningKey</code>).
            </li>
          </ul>
        </section>

        <section className="doc-section" id="rls">
          <h2 className="doc-section__title">Database isolation (Postgres FORCE RLS)</h2>
          <p className="doc-section__body">
            <code>rls.Enable()</code> applies both <code>ENABLE</code> and <code>FORCE ROW LEVEL SECURITY</code> across
            tenant tables, binding even the table owner.
          </p>
          <div className="table-wrap mt-3">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Property</th>
                  <th>Application role</th>
                  <th>Platform role</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>RLS policies</td>
                  <td>Subject to every policy</td>
                  <td>
                    <code>BYPASSRLS</code>
                  </td>
                </tr>
                <tr>
                  <td>Store constructor</td>
                  <td>
                    <code>WithRowLevelSecurity()</code>
                  </td>
                  <td>Default (no RLS wrapper)</td>
                </tr>
                <tr>
                  <td>Context pool</td>
                  <td>
                    Required (<code>scope.WithPool</code>)
                  </td>
                  <td>Not used</td>
                </tr>
                <tr>
                  <td>Operations</td>
                  <td>All user and tenant requests</td>
                  <td>Migrations, pool CRUD, suspension, cross-pool pruning</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div className="callout callout--warn mt-4">
            <strong className="callout__title">Watch quiet zero-row prunes</strong>
            <p className="callout__body">
              Running retention jobs (<code>PruneTokens</code>, <code>PruneAudit</code>) under the application role
              matches zero rows and succeeds silently. Run <code>identity validate --multi-pool</code> against the
              application DSN before shipping.
            </p>
          </div>
        </section>

        <section className="doc-section" id="gates">
          <h2 className="doc-section__title">Architectural import &amp; crypto gates</h2>
          <ul className="prose-list mt-3">
            <li>
              <strong>
                <code>internal/archtest/archgate_test.go</code>:
              </strong>{' '}
              Verifies slice isolation across {data.archSliceCount} bounded contexts, leaf purity, inward-only
              dependencies, and blocks production imports of <code>identitytest</code>.
            </li>
            <li>
              <strong>
                <code>internal/archtest/crypto_test.go</code>:
              </strong>{' '}
              Restricts crypto imports to {data.cryptoHomeCount} designated homes ({data.cryptoHomes.join(', ')}). The
              list of {data.cryptoExceptionCount} legacy exceptions may only shrink.
            </li>
          </ul>
        </section>

        <section className="doc-section" id="limits">
          <h2 className="doc-section__title">Known limitations</h2>
          <ul className="prose-list mt-3">
            <li>
              Access tokens are stateless: a revoked session's JWT stays valid until expiry plus <code>Leeway</code>.
            </li>
            <li>
              <code>Register</code> and <code>Login</code> reveal whether an account exists by design.
            </li>
            <li>
              Isolation protects against application bugs, not a malicious operator holding the <code>BYPASSRLS</code>{' '}
              role.
            </li>
            <li>Firefox and Safari cookie-splitting behavior beyond Chromium 159 is not yet tested (ADR 0013).</li>
          </ul>
        </section>
      </article>
    </div>
  );
}
