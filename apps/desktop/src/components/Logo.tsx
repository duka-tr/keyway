// The product mark: the same drawing as the application icon (branding/default/icon.svg),
// colored from the built-in brand.

export function Logo({ size }: { size: number }) {
  return (
    <svg className="logo" viewBox="0 0 64 64" width={size} height={size} aria-hidden="true" focusable="false">
      <rect width="64" height="64" rx="14" style={{ fill: "var(--brand)" }} />
      <circle cx="24" cy="32" r="10" fill="none" stroke="#fff" strokeWidth="5" />
      <path d="M34 32h20M46 32v8M53 32v6" fill="none" strokeWidth="5" strokeLinecap="round"
        style={{ stroke: "var(--accent)" }} />
    </svg>
  );
}
