// Typed wrappers around the Tauri IPC commands (apps/desktop/src-tauri/src/commands.rs).
// Secrets are never returned by any command: the UI can only ask the core to copy them.

import { invoke } from "@tauri-apps/api/core";

export type ItemKind = "folder" | "entry";
export type SecretPolicy = "store" | "never";
/** How auto-type fills in an entry (ADR 0013). */
export type AutoTypeMode = "standard" | "twoStep" | "passwordOnly";

export interface Field {
  key: string;
  value: string;
}

/** Links an entry to a window: every part that is set must match (ADR 0016). */
export interface WindowRule {
  process?: string | null;
  title?: string | null;
}

/** The window the panel was opened from and the entries matching it. */
export interface WindowContext {
  process: string;
  title: string;
  /** Set for SAP GUI screens (title `TST(1)/000`). */
  sap: { sid: string; client: string | null } | null;
  /** The rule "Link to this window" adds. */
  suggestedRule: WindowRule;
  matches: ItemDto[];
}

export interface ItemDto {
  id: string;
  kind: ItemKind;
  name: string;
  parentId: string | null;
  path: string[];
  template: string | null;
  fields: Field[];
  notes: string | null;
  secretPolicy: SecretPolicy;
  secretKeys: string[];
  windowRules: WindowRule[];
  autoType: AutoTypeMode;
  /** Shared vault id, `null` for the personal vault. */
  vault: string | null;
  /** Whether this user may change or delete it. */
  canEdit: boolean;
}

/** Role in a shared vault (ADR 0017). */
export type Role = "viewer" | "editor" | "organiser" | "admin";
export const ROLES: readonly Role[] = ["viewer", "editor", "organiser", "admin"];

/** What "Reset vault" does to a shared vault. */
export interface ResetPlan {
  id: string;
  name: string;
  action: "delete" | "leave" | "blocked";
}

export interface SharedVault {
  id: string;
  name: string;
  role: Role;
  server: string;
  members: number;
  /** Error code of the last sync, if it failed. */
  error: string | null;
}

export interface ScopeDto {
  kind: "all" | "allExcept" | "only";
  units: string[];
}

export interface SharedMember {
  id: string;
  name: string | null;
  role: Role;
  scope: ScopeDto;
  me: boolean;
}

export interface SharedInvite {
  id: string;
  name: string | null;
  role: Role;
  expires: number;
  status: "pending" | "consumed" | "revoked";
}

export interface SharedDetail {
  vault: SharedVault;
  members: SharedMember[];
  invites: SharedInvite[];
  units: { id: string; name: string }[];
}

export interface ReportLine {
  time: number;
  author: string;
  item: string | null;
  action: "created" | "updated" | "deleted";
}

/** Role order: whether `role` is at least `minimum`. */
export function roleAtLeast(role: Role, minimum: Role): boolean {
  return ROLES.indexOf(role) >= ROLES.indexOf(minimum);
}

export interface Status {
  vaultExists: boolean;
  unlocked: boolean;
  clipboardClearSeconds: number;
  autoLockSeconds: number;
  helloEnabled: boolean;
}

export interface AppInfo {
  locale: string;
  productName: string;
  vendorName: string;
  tagline: string;
  primaryColor: string;
  accentColor: string;
  shortcut: string;
  website: string | null;
  supportEmail: string | null;
  privacyUrl: string | null;
  termsUrl: string | null;
  sourceUrl: string | null;
  minPasswordChars: number;
  minSharePasswordChars: number;
  /** Screen sharing and screenshots may see the windows (until the app quits). */
  captureAllowed: boolean;
  version: string;
}

export interface EntryInput {
  id: string | null;
  name: string;
  parentId: string | null;
  template: string;
  fields: Field[];
  notes: string | null;
  secretPolicy: SecretPolicy;
  secrets: Record<string, string> | null;
  removedSecrets: string[];
  windowRules: WindowRule[];
  autoType: AutoTypeMode;
}

export interface PanelPosition {
  x: number;
  y: number;
}

export interface Settings {
  language: string | null;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  countSystemActivity: boolean;
  lockWithWindows: boolean;
  panelPosition: PanelPosition | null;
  panelSize?: { width: number; height: number } | null;
  hotkey: string | null;
  generator: GeneratorOptions;
}

/** Options of the password, PIN and key generator (kw_app::generator). */
export interface GeneratorOptions {
  kind: "password" | "pin" | "key";
  length: number;
  upper: boolean;
  lower: boolean;
  digits: boolean;
  symbols: boolean;
  avoidAmbiguous: boolean;
  exclude: string;
  pinLength: number;
  keyBytes: 16 | 32 | 64;
  keyFormat: "hex" | "base64" | "base64Url";
}

export interface Generated {
  value: string;
  bits: number;
}

/** Starting with Windows: `blocked` means turned off in Windows itself. */
export type StartupState = "unavailable" | "off" | "on" | "blocked";

export interface ImportSummary {
  folders: number;
  entries: number;
  /** Items that already existed (same id, from an earlier import) and were updated. */
  updated: number;
}

export interface ImportChoice {
  fileName: string;
  kind: "package" | "csv";
}

export interface FolderInput {
  id: string | null;
  name: string;
  parentId: string | null;
}

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  status: () => invoke<Status>("status"),
  createVault: (password: string) => invoke<string>("create_vault", { password }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  recover: (recoveryKey: string, newPassword: string) =>
    invoke<string>("recover", { recoveryKey, newPassword }),
  lock: () => invoke<void>("lock"),
  items: () => invoke<ItemDto[]>("items"),
  search: (query: string) => invoke<ItemDto[]>("search", { query }),
  copyField: (id: string, key: string) => invoke<void>("copy_field", { id, key }),
  copySecret: (id: string, key: string) => invoke<void>("copy_secret", { id, key }),
  saveEntry: (input: EntryInput) => invoke<string>("save_entry", { input }),
  saveFolder: (input: FolderInput) => invoke<string>("save_folder", { input }),
  deleteItem: (id: string) => invoke<void>("delete_item", { id }),
  /** A folder with everything in it; resolves to the number of entries deleted. */
  deleteFolderTree: (id: string) => invoke<number>("delete_folder_tree", { id }),
  hidePanel: () => invoke<void>("hide_panel"),
  /** The user did something (key, click): keeps the vault from locking while in use. */
  noteActivity: () => invoke<void>("note_activity"),
  autoType: (id: string) => invoke<void>("auto_type", { id }),
  setHotkey: (hotkey: string) => invoke<string>("set_hotkey", { hotkey }),
  /** Sign-in screens use the small fixed panel; the unlocked panel the user's size. */
  setCompact: (compact: boolean) => invoke<void>("set_compact", { compact }),
  startupState: () => invoke<StartupState>("startup_state"),
  setStartup: (enabled: boolean) => invoke<StartupState>("set_startup", { enabled }),
  /** Let screen sharing see the windows until the app quits. */
  setCaptureAllowed: (allowed: boolean) => invoke<void>("set_capture_allowed", { allowed }),
  /** Keep the windows out of every recording while `on`, whatever the setting says. */
  protectScreen: (on: boolean) => invoke<void>("protect_screen", { on }),
  /** The brand's website or a mail to its support address, in the default program. */
  openLink: (kind: "website" | "support" | "privacy" | "terms" | "source") => invoke<void>("open_link", { kind }),
  /** Needs the master password again: the package holds every secret in it. */
  exportPackage: (folderId: string | null, masterPassword: string, sharePassword: string) =>
    invoke<boolean>("export_package", { folderId, masterPassword, sharePassword }),
  /** A whole shared vault, encrypted (admins only); needs the master password again. */
  exportSharedPackage: (vault: string, masterPassword: string, sharePassword: string) =>
    invoke<boolean>("export_shared_package", { vault, masterPassword, sharePassword }),
  /** A whole shared vault, not encrypted (admins only); needs the master password. */
  exportSharedCsv: (vault: string, masterPassword: string) =>
    invoke<boolean>("export_shared_csv", { vault, masterPassword }),
  exportCsv: (folderId: string | null, masterPassword: string) =>
    invoke<boolean>("export_csv", { folderId, masterPassword }),
  chooseImport: () => invoke<ImportChoice | null>("choose_import"),
  helloAvailable: () => invoke<boolean>("hello_available"),
  unlockWithHello: () => invoke<void>("unlock_with_hello"),
  enableHello: () => invoke<void>("enable_hello"),
  disableHello: () => invoke<void>("disable_hello"),
  windowContext: () => invoke<WindowContext | null>("window_context"),
  resetVault: (password: string, force = false) => invoke<void>("reset_vault", { password, force }),
  sharedResetPlan: () => invoke<ResetPlan[]>("shared_reset_plan"),
  sharedVaults: () => invoke<SharedVault[]>("shared_vaults"),
  createSharedVault: (name: string, server: string, token: string | null, myName: string) =>
    invoke<string>("create_shared_vault", { name, server, token, myName }),
  joinSharedVault: (code: string) => invoke<string>("join_shared_vault", { code }),
  syncShared: () => invoke<string[]>("sync_shared"),
  sharedDetail: (vault: string) => invoke<SharedDetail>("shared_detail", { vault }),
  inviteMember: (vault: string, name: string, role: Role, scope: ScopeDto, days: number) =>
    invoke<string>("invite_member", { vault, name, role, scope, days }),
  revokeInvite: (vault: string, invite: string) => invoke<void>("revoke_invite", { vault, invite }),
  setMemberRole: (vault: string, user: string, role: Role) => invoke<void>("set_member_role", { vault, user, role }),
  setMemberScope: (vault: string, user: string, scope: ScopeDto) =>
    invoke<void>("set_member_scope", { vault, user, scope }),
  removeMember: (vault: string, user: string) => invoke<string[]>("remove_member", { vault, user }),
  renameSharedVault: (vault: string, name: string) => invoke<void>("rename_shared_vault", { vault, name }),
  /** `force`: remove it from this computer even if the server cannot be reached. */
  leaveSharedVault: (vault: string, del: boolean, force = false) =>
    invoke<void>("leave_shared_vault", { vault, delete: del, force }),
  sharedReport: (vault: string) => invoke<ReportLine[]>("shared_report", { vault }),
  startDeviceTransfer: () => invoke<string>("start_device_transfer"),
  finishDeviceTransfer: (code: string) => invoke<string[]>("finish_device_transfer", { code }),
  copyFolderToShared: (folder: string, vault: string) => invoke<number>("copy_folder_to_shared", { folder, vault }),
  moveFolderToShared: (folder: string, vault: string) => invoke<number>("move_folder_to_shared", { folder, vault }),
  saveEntryIn: (vault: string | null, input: EntryInput) => invoke<string>("save_entry_in", { vault, input }),
  saveFolderIn: (vault: string | null, input: FolderInput) => invoke<string>("save_folder_in", { vault, input }),
  openSharing: (vault: string) => invoke<void>("open_sharing", { vault }),
  copyCode: (code: string) => invoke<void>("copy_code", { code }),
  generateSecret: (options: GeneratorOptions) => invoke<Generated>("generate_secret", { options }),
  copyGenerated: () => invoke<void>("copy_generated"),
  importFile: (sharePassword: string | null, targetId: string | null) =>
    invoke<ImportSummary>("import_file", { sharePassword, targetId }),
  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  /** Re-keys the vault; resolves to the new recovery key (show it once, like at setup). */
  changePassword: (current: string, newPassword: string) =>
    invoke<string>("change_password", { current, newPassword }),
};

/** Normalize a rejected IPC promise to an error code string. */
export function errorCode(error: unknown): string {
  return typeof error === "string" ? error : "internal";
}
