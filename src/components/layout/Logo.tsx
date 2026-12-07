/** PortLens mark (same artwork as src-tauri/icons/app-icon.svg), inline so it needs no asset request. */
export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 1024 1024" aria-hidden focusable="false">
      <rect
        x="32"
        y="32"
        width="960"
        height="960"
        rx="216"
        fill="#151F32"
        stroke="#1E2A44"
        strokeWidth="12"
      />
      <circle cx="452" cy="452" r="232" fill="none" stroke="#38BDF8" strokeWidth="64" />
      <line
        x1="622"
        y1="622"
        x2="800"
        y2="800"
        stroke="#38BDF8"
        strokeWidth="84"
        strokeLinecap="round"
      />
      <g stroke="#34D399" strokeWidth="18" strokeLinecap="round">
        <line x1="452" y1="372" x2="372" y2="512" />
        <line x1="452" y1="372" x2="532" y2="512" />
        <line x1="372" y1="512" x2="532" y2="512" />
      </g>
      <g fill="#34D399">
        <circle cx="452" cy="372" r="34" />
        <circle cx="372" cy="512" r="34" />
        <circle cx="532" cy="512" r="34" />
      </g>
    </svg>
  );
}
