// Minimal inline icon set (stroke icons, 20px grid). Decorative: always aria-hidden.

const PATHS = {
  search: "M9 15a6 6 0 1 0 0-12 6 6 0 0 0 0 12Zm4.5-1.5L18 18",
  user: "M10 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Zm-6 7c0-3 2.7-5 6-5s6 2 6 5",
  key: "M7.5 13a4.5 4.5 0 1 1 3.9-6.7L18 6.3v3h-2v2h-2l-1.6-1.6A4.5 4.5 0 0 1 7.5 13Zm-1-4.5h.01",
  edit: "M4 16v-2.5L13.5 4 16 6.5 6.5 16H4Z",
  plus: "M10 4v12M4 10h12",
  folder: "M3 6.5A1.5 1.5 0 0 1 4.5 5H8l1.5 1.5h6A1.5 1.5 0 0 1 17 8v6.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 3 14.5v-8Z",
  lock: "M6 9V7a4 4 0 1 1 8 0v2M5 9h10v8H5z",
  close: "M5 5l10 10M15 5 5 15",
  refresh: "M16 10a6 6 0 1 1-1.8-4.3M16 3.5v3h-3",
  wand: "M3.5 16.5 12 8M13.5 3v2.5M16.5 6H14M15.8 3.7l-1.4 1.4M9.5 4l.8 1.2M16 10.5l-1.2-.8",
  eye: "M2 10s3-5.5 8-5.5S18 10 18 10s-3 5.5-8 5.5S2 10 2 10Zm8 2.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z",
  copy: "M7 7V4.5A1.5 1.5 0 0 1 8.5 3h7A1.5 1.5 0 0 1 17 4.5v7a1.5 1.5 0 0 1-1.5 1.5H13M4.5 7h7A1.5 1.5 0 0 1 13 8.5v7a1.5 1.5 0 0 1-1.5 1.5h-7A1.5 1.5 0 0 1 3 15.5v-7A1.5 1.5 0 0 1 4.5 7Z",
  settings: "M10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Zm6.4-1.3.1-1.2-.1-1.2 1.7-1.3-1.7-2.9-2 .7a6 6 0 0 0-2-1.2L12 2h-4l-.4 2.1a6 6 0 0 0-2 1.2l-2-.7-1.7 2.9 1.7 1.3-.1 1.2.1 1.2-1.7 1.3 1.7 2.9 2-.7a6 6 0 0 0 2 1.2L8 18h4l.4-2.1a6 6 0 0 0 2-1.2l2 .7 1.7-2.9-1.7-1.3Z",
  type: "M2.5 6h15v8h-15zM5 8.5h1M8 8.5h1M11 8.5h1M14 8.5h1M6 11.5h8",
  fingerprint: "M5.5 8.5a4.5 4.5 0 0 1 9 0v2M10 8v4.5a5 5 0 0 1-1.5 3.6M7.5 9v2.5c0 1.3-.4 2.5-1.2 3.5M12.5 10.5v1.2a8 8 0 0 1-.9 3.8M3.5 12V8.5a6.5 6.5 0 0 1 11-4.7",
  shield: "M10 2.5 16 5v4.5c0 4-2.6 6.7-6 8-3.4-1.3-6-4-6-8V5l6-2.5Z",
  chevronRight: "M8 5l5 5-5 5",
  chevronDown: "M5 8l5 5 5-5",
  expandAll: "M6 4.5l4 4 4-4M6 11.5l4 4 4-4",
  collapseAll: "M6 8.5l4-4 4 4M6 15.5l4-4 4 4",
  export: "M10 3v9M6.5 6.5 10 3l3.5 3.5M4 12.5V16h12v-3.5",
  move: "M3 10h11M10.5 6l4 4-4 4M17 4v12",
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
