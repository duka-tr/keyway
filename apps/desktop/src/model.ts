// Field keys and message-id helpers shared by the UI.
//
// Entries are deliberately simple: name, username, password, notes and any number of
// user-defined fields (visible or hidden). Built-in keys below only exist so that
// entries created by earlier builds still show translated labels.

/** Built-in field keys with translated labels (`field-*` messages). */
export const KNOWN_FIELDS = [
  "username",
  "url",
  "sid",
  "client",
  "language",
  "appServer",
  "instance",
  "router",
  "vpnClient",
  "gateway",
  "group",
  "host",
  "port",
  "domain",
] as const;

/** Template id stored on new entries (kept in the data model for future automation). */
export const DEFAULT_TEMPLATE = "generic";

/** Every error code the Rust `AppError` can serialize to. */
export const ERROR_CODES = [
  "noVault",
  "vaultExists",
  "notAVault",
  "locked",
  "wrongPassword",
  "invalidRecoveryKey",
  "wrongRecoveryKey",
  "weakPassword",
  "weakSharePassword",
  "commonPassword",
  "corrupt",
  "notFound",
  "fieldNotFound",
  "nameRequired",
  "policyViolation",
  "invalidParent",
  "folderNotEmpty",
  "invalidField",
  "invalidWindowRule",
  "invalidSettings",
  "nothingToType",
  "autoTypeTargetLost",
  "autoTypeBlocked",
  "invalidHotkey",
  "hotkeyUnavailable",
  "invalidImport",
  "wrongSharePassword",
  "helloUnavailable",
  "helloCancelled",
  "helloNotEnabled",
  "helloFailed",
  "syncOffline",
  "syncRemoved",
  "syncAccessLost",
  "itemAmbiguous",
  "syncForbidden",
  "inviteUnusable",
  "invalidCode",
  "deviceCodeUnusable",
  "otherIdentity",
  "deviceLimit",
  "invalidGenerator",
  "creationToken",
  "accountSuspended",
  "accountExpired",
  "syncConflict",
  "keyMissing",
  "incompatibleServer",
  "syncFailed",
  "resetBlocked",
  "clipboard",
  "io",
  "internal",
] as const;

/** Lock reasons sent with `kw://locked` and their notice message ids. */
export const LOCK_NOTICES: Record<string, string | undefined> = {
  idle: "toast-auto-locked",
  screenLocked: "toast-locked-screen",
  resumed: "toast-locked-sleep",
};

export function kebab(key: string): string {
  return key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
}

export const fieldLabelId = (key: string) => `field-${kebab(key)}`;
export const errorMessageId = (code: string) =>
  `error-${kebab((ERROR_CODES as readonly string[]).includes(code) ? code : "internal")}`;

/** Display label for a field: translated for built-in keys, as typed for user fields. */
export function fieldLabel(key: string, t: (id: string) => string): string {
  return (KNOWN_FIELDS as readonly string[]).includes(key) ? t(fieldLabelId(key)) : key;
}

/**
 * Short label for a window rule: "SAP · TST" for an SAP GUI system rule, otherwise
 * "program · title" with whatever parts are set.
 */
export function ruleLabel(
  rule: { process?: string | null; title?: string | null },
  t: (id: string, args?: Record<string, string>) => string,
): string {
  const process = (rule.process ?? "").trim();
  const title = (rule.title ?? "").trim();
  const sap = /^saplogon(\.exe)?$/i.test(process) ? /^([A-Z][A-Z0-9]{2})\*$/.exec(title) : null;
  if (sap?.[1]) return t("editor-window-sap", { sid: sap[1] });
  return [process, title].filter(Boolean).join(" · ");
}

/** Key data needed to turn a key press into a shortcut. */
export interface KeyPress {
  code: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
}

/**
 * Shortcut text ("Ctrl+Alt+K") for a key press, or null while only modifiers are held
 * or for keys a shortcut cannot use. The core validates the result again.
 */
export function shortcutFromKey(e: KeyPress): string | null {
  let key: string | null = null;
  if (/^Key[A-Z]$/.test(e.code)) key = e.code.slice(3);
  else if (/^Digit[0-9]$/.test(e.code)) key = e.code.slice(5);
  else if (/^F([1-9]|1[0-9]|2[0-4])$/.test(e.code)) key = e.code;
  else if (e.code === "Space") key = "Space";
  if (!key) return null;
  const mods = [
    e.ctrlKey && "Ctrl",
    e.altKey && "Alt",
    e.shiftKey && "Shift",
    e.metaKey && "Win",
  ].filter(Boolean);
  return [...mods, key].join("+");
}

/**
 * What is wrong with a new password and its repetition, the length first: "do not match"
 * would send the user to the wrong field when the password cannot be used anyway.
 */
export function newPasswordProblem(password: string, confirm: string, min: number): "tooShort" | "mismatch" | null {
  if ([...password].length < min) return "tooShort";
  return password === confirm ? null : "mismatch";
}

/** Errors after which a shared vault may still be removed from this computer only. */
export const LEAVE_LOCALLY = ["syncOffline", "syncFailed", "accountSuspended", "accountExpired"];

/** Shortest time between two activity reports to the core (key presses, clicks). */
export const ACTIVITY_REPORT_MS = 5_000;

/**
 * A throttled reporter of user activity: the core resets its idle timer only for real
 * user actions, never for background reloads (audit D-1).
 */
export function activityReporter(
  report: () => void,
  now: () => number = Date.now,
  interval = ACTIVITY_REPORT_MS,
): () => void {
  let last = Number.NEGATIVE_INFINITY;
  return () => {
    const time = now();
    if (time - last >= interval) {
      last = time;
      report();
    }
  };
}

/**
 * Index of the selected row among `keys`: the selection is kept by key, so a background
 * reload never moves it to another entry (audit D-4); the first row when unknown.
 */
export function selectedIndex(keys: readonly string[], selected: string | null): number {
  if (selected === null) return 0;
  const index = keys.indexOf(selected);
  return index < 0 ? 0 : index;
}

/**
 * Whether the user's choice still stands: a chosen row that disappeared (e.g. removed by
 * a sync) is no choice any more, so Enter does not fall back to the first row (R2-6).
 */
export function choiceStands(keys: readonly string[], selected: string | null, chosen: boolean): boolean {
  return chosen && selected !== null && keys.includes(selected);
}

/**
 * The entry Enter fills in. With window matches or a search the first row is a real
 * suggestion; otherwise it is just the top of the tree, so only an explicit choice (arrow
 * keys, click) counts (audit D-13).
 */
export function enterTarget<T>(
  entries: readonly T[],
  index: number,
  { chosen, hasMatches, searching }: { chosen: boolean; hasMatches: boolean; searching: boolean },
): T | null {
  const entry = entries[index] ?? null;
  if (entry === null) return null;
  return chosen || hasMatches || searching ? entry : null;
}

/** Ids of every folder below `folder`: not a valid new parent for it (audit D-16). */
export function folderDescendants(
  items: readonly { id: string; parentId: string | null; kind: string }[],
  folder: string,
): Set<string> {
  const out = new Set<string>();
  let frontier = [folder];
  while (frontier.length > 0) {
    const next: string[] = [];
    for (const item of items) {
      if (item.kind === "folder" && item.parentId && frontier.includes(item.parentId) && !out.has(item.id)) {
        out.add(item.id);
        next.push(item.id);
      }
    }
    frontier = next;
  }
  return out;
}
