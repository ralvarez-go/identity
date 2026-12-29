import { COOKIE_BUDGET_ENTRIES, COOKIE_LIMIT_BYTES, COOKIE_SCALE_MAX_BYTES } from '../data/visuals';

const FMT_NUM = new Intl.NumberFormat('en-US');

export function MlDsaRuler({ showIntro = true }: { showIntro?: boolean }) {
  return (
    <div className="mldsa-ruler">
      {showIntro && (
        <p className="mldsa-ruler__intro">
          RFC 6265bis caps each browser cookie at {FMT_NUM.format(COOKIE_LIMIT_BYTES)} octets and drops larger cookies
          silently. Measurements from ADR 0013 (headless Chromium 159):
        </p>
      )}
      <div className="mldsa-ruler__rows">
        {COOKIE_BUDGET_ENTRIES.map((entry) => (
          <div key={entry.id} className="mldsa-row">
            <div className="mldsa-row__meta">
              <span className="mldsa-row__name">{entry.fullLabel}</span>
              <span className="mldsa-row__size">{entry.fullSizeLabel}</span>
            </div>
            <div className="mldsa-bar">
              {entry.id === 'split' ? (
                <>
                  <div className="mldsa-bar__fill mldsa-bar__fill--split-a">name</div>
                  <div className="mldsa-bar__fill mldsa-bar__fill--split-b">name.1</div>
                </>
              ) : entry.id === 'mldsa65' ? (
                <div className="mldsa-bar__fill mldsa-bar__fill--mldsa65">
                  dropped &gt; {FMT_NUM.format(COOKIE_LIMIT_BYTES)} B
                </div>
              ) : (
                <div className={`mldsa-bar__fill mldsa-bar__fill--${entry.barClass}`} />
              )}
            </div>
          </div>
        ))}
      </div>
      <div className="mldsa-ruler__legend">
        <span>0 B</span>
        <span className="mldsa-ruler__limit">{FMT_NUM.format(COOKIE_LIMIT_BYTES)} B RFC 6265bis limit</span>
        <span>{FMT_NUM.format(COOKIE_SCALE_MAX_BYTES)} B</span>
      </div>
    </div>
  );
}
