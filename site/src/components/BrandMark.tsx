export function BrandMark() {
  return (
    <svg className="brand__mark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <rect width="32" height="32" fill="currentColor" fillOpacity="0.1" />
      <path
        d="M16 4.5 26 10.25v11.5L16 27.5 6 21.75v-11.5L16 4.5Z"
        stroke="var(--text-accent)"
        strokeWidth="1.9"
        strokeLinejoin="round"
      />
      <path
        d="M16 10.25 21 13.1v5.8L16 21.75 11 18.9v-5.8L16 10.25Z"
        fill="var(--text-accent)"
        fillOpacity="0.2"
        stroke="var(--text-accent)"
        strokeWidth="1.25"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="16" r="2.2" fill="var(--text-accent)" />
    </svg>
  );
}
