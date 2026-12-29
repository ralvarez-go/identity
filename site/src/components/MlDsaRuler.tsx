export function MlDsaRuler({ showIntro = true }: { showIntro?: boolean }) {
  return (
    <div className="mldsa-ruler">
      {showIntro && (
        <p className="mldsa-ruler__intro">
          RFC 6265bis caps each browser cookie at 4,096 octets and drops larger cookies silently. Measurements from ADR
          0013 (headless Chromium 159):
        </p>
      )}
      <div className="mldsa-ruler__rows">
        <div className="mldsa-row">
          <div className="mldsa-row__meta">
            <span className="mldsa-row__name">EdDSA (Ed25519)</span>
            <span className="mldsa-row__size">598 B — 1 cookie</span>
          </div>
          <div className="mldsa-bar">
            <div className="mldsa-bar__fill mldsa-bar__fill--eddsa" />
          </div>
        </div>

        <div className="mldsa-row">
          <div className="mldsa-row__meta">
            <span className="mldsa-row__name">ML-DSA-44</span>
            <span className="mldsa-row__size">3,744 B — 352 B margin</span>
          </div>
          <div className="mldsa-bar">
            <div className="mldsa-bar__fill mldsa-bar__fill--mldsa44" />
          </div>
        </div>

        <div className="mldsa-row">
          <div className="mldsa-row__meta">
            <span className="mldsa-row__name">ML-DSA-65 (single cookie)</span>
            <span className="mldsa-row__size">4,929 B — silently dropped</span>
          </div>
          <div className="mldsa-bar">
            <div className="mldsa-bar__fill mldsa-bar__fill--mldsa65">dropped &gt; 4,096 B</div>
          </div>
        </div>

        <div className="mldsa-row">
          <div className="mldsa-row__meta">
            <span className="mldsa-row__name">ML-DSA-65 (gin split cookies)</span>
            <span className="mldsa-row__size">name + name.1 — kept</span>
          </div>
          <div className="mldsa-bar">
            <div className="mldsa-bar__fill mldsa-bar__fill--split-a">name</div>
            <div className="mldsa-bar__fill mldsa-bar__fill--split-b">name.1</div>
          </div>
        </div>
      </div>
      <div className="mldsa-ruler__legend">
        <span>0 B</span>
        <span className="mldsa-ruler__limit">4,096 B RFC 6265bis limit</span>
        <span>5,600 B</span>
      </div>
    </div>
  );
}
