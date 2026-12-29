export function SliceMotif({ name }: { name: string }) {
  return (
    <svg className="bento__motif" viewBox="0 0 120 100" fill="none" aria-hidden="true">
      {name === 'auth' && (
        <>
          <circle cx="88" cy="50" r="36" />
          <circle cx="88" cy="50" r="22" />
          <polygon points="88,36 100,50 88,64 76,50" />
          <line x1="88" y1="6" x2="88" y2="20" />
          <line x1="88" y1="80" x2="88" y2="94" />
        </>
      )}
      {name === 'oauth' && (
        <>
          <polygon points="90,14 114,50 90,86 66,50" />
          <circle cx="62" cy="50" r="14" />
          <line x1="20" y1="50" x2="48" y2="50" />
          <line x1="76" y1="50" x2="114" y2="50" />
        </>
      )}
      {name === 'org' && (
        <>
          <rect x="74" y="14" width="24" height="16" />
          <rect x="52" y="54" width="22" height="16" />
          <rect x="88" y="54" width="22" height="16" />
          <polyline points="86,30 86,42 63,42 63,54" />
          <polyline points="86,42 99,42 99,54" />
        </>
      )}
      {name === 'user' && (
        <>
          <circle cx="86" cy="34" r="14" />
          <path d="M58 84 C58 64 114 64 114 84" />
          <polyline points="52,20 52,12 60,12" />
          <polyline points="112,20 112,12 104,12" />
        </>
      )}
      {name === 'pat' && (
        <>
          <circle cx="68" cy="50" r="16" />
          <line x1="84" y1="50" x2="114" y2="50" />
          <line x1="100" y1="50" x2="100" y2="64" />
          <line x1="110" y1="50" x2="110" y2="60" />
        </>
      )}
      {name === 'serviceaccount' && (
        <>
          <rect x="64" y="24" width="44" height="44" />
          <rect x="76" y="36" width="20" height="20" />
          <line x1="50" y1="36" x2="64" y2="36" />
          <line x1="50" y1="56" x2="64" y2="56" />
        </>
      )}
      {name === 'scope' && (
        <>
          <rect x="54" y="18" width="54" height="54" />
          <rect x="66" y="30" width="30" height="30" />
          <line x1="81" y1="10" x2="81" y2="80" />
          <line x1="46" y1="45" x2="116" y2="45" />
        </>
      )}
      {name === 'migrate' && (
        <>
          <polygon points="86,18 114,32 86,46 58,32" />
          <polyline points="58,48 86,62 114,48" />
          <polyline points="58,64 86,78 114,64" />
        </>
      )}
    </svg>
  );
}
