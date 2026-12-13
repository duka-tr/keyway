// The unlocked panel: search-first list with copy actions and keyboard control.

import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { api, errorCode, roleAtLeast, type ItemDto, type SharedVault, type WindowContext } from "../api";
import { useApp } from "../context";
import { enterTarget, fieldLabel, selectedIndex, choiceStands } from "../model";
import { EntryEditor, FolderEditor, type EntryDraft } from "./Editors";
import { GeneratorView } from "./GeneratorView";
import { LicensesView } from "./LicensesView";
import { SettingsView, type SettingsTab } from "./SettingsView";
import { ExportView, ImportView } from "./TransferViews";
import { Icon } from "./Icon";

type Editing =
  | { kind: "entry"; item: ItemDto | null; draft?: EntryDraft }
  | { kind: "folder"; item: ItemDto | null }
  | { kind: "settings"; tab?: SettingsTab }
  | { kind: "export"; folder: ItemDto | null }
  | { kind: "import" }
  | { kind: "licenses" }
  | { kind: "generator" }
  | null;

/** Id prefix of the synthetic folders that head each vault in the "All" tab. */
export const GROUP_PREFIX = "vault:";

/**
 * Tabs above the list: "All", "Personal" (only when it has items) and each shared vault;
 * none when only one vault is in use.
 */
export function vaultTabs(items: ItemDto[], shared: { id: string; name: string }[], allLabel: string, personalLabel: string): { id: string; name: string }[] {
  const personal = items.some((i) => !i.vault);
  const tabs = [...(personal ? [{ id: "personal", name: personalLabel }] : []), ...shared];
  return tabs.length > 1 ? [{ id: "all", name: allLabel }, ...tabs] : [];
}

const TAB_KEY = "kw.tab";

/** Unused this long, the panel opens on the list again instead of the settings. */
export const RETURN_TO_LIST_MS = 60_000;

/**
 * Whether the panel should leave `editing` when it is shown again after `idleMs` without
 * use. Only screens without unsaved work (settings, export, import) are left; entry and
 * folder editors stay so nothing typed is lost.
 */
export function leaveOnReturn(editing: { kind: string } | null, idleMs: number): boolean {
  return idleMs >= RETURN_TO_LIST_MS && !!editing && ["settings", "export", "import", "licenses"].includes(editing.kind);
}

function loadTab(): string {
  try {
    return window.localStorage.getItem(TAB_KEY) ?? "all";
  } catch {
    return "all";
  }
}

function saveTab(tab: string) {
  try {
    window.localStorage.setItem(TAB_KEY, tab);
  } catch {
    // Not remembered; the panel still works.
  }
}

function groupFolder(id: string, name: string, vault: string | null): ItemDto {
  return {
    id: GROUP_PREFIX + id, kind: "folder", name, parentId: null, path: [], template: null, fields: [],
    notes: null, secretPolicy: "store", secretKeys: [], windowRules: [], autoType: "standard", vault, canEdit: false,
  };
}

/** Folders first, then by name (shared items arrive unsorted). */
function sortItems(items: ItemDto[]): ItemDto[] {
  return [...items].sort((a, b) =>
    a.kind === b.kind ? a.name.localeCompare(b.name, undefined, { sensitivity: "base" }) : a.kind === "folder" ? -1 : 1);
}

/**
 * Items for the tree of a tab (ADR 0017): `all` puts the personal vault and every shared
 * vault under a heading folder each; `personal` or a vault id shows only that vault.
 * Without shared vaults the personal items are returned unchanged.
 */
export function groupItems(items: ItemDto[], shared: { id: string; name: string }[], tab: string, personalLabel: string): ItemDto[] {
  if (shared.length === 0) return items;
  // One vault in use (shared only, the personal one empty): no headings.
  if (shared.length === 1 && !items.some((i) => !i.vault)) return sortItems(items);
  if (tab === "personal") return items.filter((i) => !i.vault);
  if (tab !== "all" && shared.some((v) => v.id === tab)) return sortItems(items.filter((i) => i.vault === tab));
  const under = (group: string) => (i: ItemDto) => (i.parentId ? i : { ...i, parentId: GROUP_PREFIX + group });
  const out = [groupFolder("personal", personalLabel, null), ...items.filter((i) => !i.vault).map(under("personal"))];
  for (const v of shared) {
    out.push(groupFolder(v.id, v.name, v.id), ...sortItems(items.filter((i) => i.vault === v.id)).map(under(v.id)));
  }
  return out;
}

/** A list row; `key` is unique even when an entry appears both as a match and in the tree. */
export interface Row {
  item: ItemDto;
  depth: number;
  key: string;
}

/**
 * Rows of the panel list: search results while searching; otherwise the entries matching
 * the window the panel was opened from (ADR 0016), followed by the tree (unless `showTree`
 * is false) without the contents of collapsed folders.
 */
export function listRows(
  query: string,
  results: ItemDto[],
  items: ItemDto[],
  matches: ItemDto[],
  collapsed: ReadonlySet<string> = new Set(),
  showTree = true,
): Row[] {
  if (query.trim()) return results.map((item) => ({ item, depth: 0, key: item.id }));
  return [
    ...matches.map((item) => ({ item, depth: 0, key: `window-${item.id}` })),
    ...(showTree ? treeOrder(items, collapsed) : []).map(({ item, depth }) => ({ item, depth, key: item.id })),
  ];
}

/** Number of entries in each folder, sub-folders included. */
export function entryCounts(items: ItemDto[]): Map<string, number> {
  const byId = new Map(items.map((i) => [i.id, i]));
  const counts = new Map<string, number>();
  for (const item of items) {
    if (item.kind !== "entry") continue;
    const seen = new Set<string>();
    for (let p = item.parentId; p && !seen.has(p); p = byId.get(p)?.parentId ?? null) {
      seen.add(p);
      counts.set(p, (counts.get(p) ?? 0) + 1);
    }
  }
  return counts;
}

const COLLAPSED_KEY = "kw.collapsedFolders";

/** Collapsed folders are a per-device convenience: browser storage, best effort. */
function loadCollapsed(): Set<string> {
  try {
    const raw = window.localStorage.getItem(COLLAPSED_KEY);
    const ids: unknown = raw ? JSON.parse(raw) : [];
    return new Set(Array.isArray(ids) ? ids.filter((i): i is string => typeof i === "string") : []);
  } catch {
    return new Set();
  }
}

function saveCollapsed(ids: Set<string>) {
  try {
    window.localStorage.setItem(COLLAPSED_KEY, JSON.stringify([...ids]));
  } catch {
    // Not remembered; the panel still works.
  }
}

/** Tree order: each folder followed by its children, depth-first, names already sorted. */
export function treeOrder(items: ItemDto[], collapsed: ReadonlySet<string> = new Set()): { item: ItemDto; depth: number }[] {
  const children = new Map<string | null, ItemDto[]>();
  for (const item of items) {
    const list = children.get(item.parentId) ?? [];
    list.push(item);
    children.set(item.parentId, list);
  }
  const out: { item: ItemDto; depth: number }[] = [];
  const visit = (parent: string | null, depth: number) => {
    for (const item of children.get(parent) ?? []) {
      out.push({ item, depth });
      if (item.kind === "folder" && depth < 32 && !collapsed.has(item.id)) visit(item.id, depth + 1);
    }
  };
  visit(null, 0);
  return out;
}

export function MainView({ onLock, onInfoChanged, onRecoveryKey }: {
  onLock: () => void;
  /** Settings that the app info carries (language, shortcut) changed. */
  onInfoChanged: () => void;
  /** The master password was changed: show the new recovery key once. */
  onRecoveryKey: (key: string) => void;
}) {
  const { t, status, toast, errorText } = useApp();
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<ItemDto[]>([]);
  const [results, setResults] = useState<ItemDto[]>([]);
  // The selected row is kept by key (not position) so background reloads never move it
  // to another entry (audit D-4); `chosen`: picked with the arrows or a click.
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [chosen, setChosen] = useState(false);
  const [editing, setEditing] = useState<Editing>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [context, setContext] = useState<WindowContext | null>(null);
  const [collapsed, setCollapsed] = useState<Set<string>>(loadCollapsed);
  // With matches for the current window, "All entries" starts folded to keep the list short.
  const [treeOpen, setTreeOpen] = useState(true);
  const [shared, setShared] = useState<SharedVault[]>([]);
  const [tab, setTab] = useState<string>(loadTab);
  const lastSync = useRef(0);
  const search = useRef<HTMLInputElement>(null);

  // Best effort: without a window context the panel simply shows the tree. Only when the
  // panel is shown: the window it came from does not change in between.
  const refreshContext = useCallback(async () => {
    const next = await api.windowContext().catch(() => null);
    setContext(next);
    setTreeOpen(!next?.matches.length);
    setSelectedKey(null);
    setChosen(false);
  }, []);

  // Clicking a row must not steal the keyboard: arrows and Enter keep working from the
  // search box (Enter on a focused row button would only toggle its details).
  function keepKeyboard() {
    search.current?.focus({ preventScroll: true });
  }

  function toggleFolder(id: string) {
    setCollapsed((current) => {
      const next = new Set(current);
      if (!next.delete(id)) next.add(id);
      saveCollapsed(next);
      return next;
    });
  }

  // Reloads the lists only: the selection, the window matches and the folded tree stay
  // as they are (a background sync must not change what Enter fills in; audit D-4).
  const reload = useCallback(async () => {
    try {
      setItems(await api.items());
      setShared(await api.sharedVaults());
    } catch (err) {
      toast(errorText(errorCode(err)));
    }
  }, [toast, errorText]);

  // Shared vaults: sync when the panel opens (at most every 20 s; the core also syncs every
  // minute), and reload when the core reports changes. Removals are announced.
  const syncSoon = useCallback(() => {
    if (Date.now() - lastSync.current < 20_000) return;
    lastSync.current = Date.now();
    void api.syncShared().catch(() => undefined);
  }, []);

  useEffect(() => {
    const onShared = (e: Event) => {
      const removed = (e as CustomEvent<string[]>).detail ?? [];
      for (const name of removed) toast(t("toast-shared-removed", { name }));
      void reload();
    };
    window.addEventListener("kw-shared", onShared);
    syncSoon();
    return () => window.removeEventListener("kw-shared", onShared);
  }, [reload, syncSoon, toast, t]);

  // Last time the user did something in the panel (see `leaveOnReturn`).
  const lastUse = useRef(Date.now());
  useEffect(() => {
    const used = () => {
      lastUse.current = Date.now();
    };
    window.addEventListener("pointerdown", used, true);
    window.addEventListener("keydown", used, true);
    return () => {
      window.removeEventListener("pointerdown", used, true);
      window.removeEventListener("keydown", used, true);
    };
  }, []);

  useEffect(() => {
    void reload();
    void refreshContext();
    search.current?.focus();
    const focus = () => {
      if (leaveOnReturn(latest.current.editing, Date.now() - lastUse.current)) setEditing(null);
      lastUse.current = Date.now();
      void refreshContext();
      syncSoon();
      search.current?.focus();
      search.current?.select();
    };
    window.addEventListener("kw-focus", focus);
    return () => window.removeEventListener("kw-focus", focus);
  }, [reload, refreshContext, syncSoon]);

  // A new query starts at its best hit; re-running it after a reload keeps the selection.
  useEffect(() => {
    setSelectedKey(null);
    setChosen(false);
  }, [query]);

  useEffect(() => {
    let cancelled = false;
    if (!query.trim()) {
      setResults([]);
      return;
    }
    api
      .search(query)
      .then((r) => {
        if (!cancelled) setResults(r);
      })
      .catch((err) => toast(errorText(errorCode(err))));
    return () => {
      cancelled = true;
    };
  }, [query, items, toast, errorText]);

  const tabs = useMemo(() => vaultTabs(items, shared, t("vault-all"), t("vault-personal")), [items, shared, t]);
  const activeTab = tabs.some((v) => v.id === tab) ? tab : "all";
  const tree = useMemo(() => groupItems(items, shared, activeTab, t("vault-personal")), [items, shared, activeTab, t]);
  const vaultNames = useMemo(() => new Map(shared.map((v) => [v.id, v.name])), [shared]);
  const matches = useMemo(() => context?.matches ?? [], [context]);
  const rows = useMemo(
    () => listRows(query, results, tree, matches, collapsed, treeOpen || matches.length === 0),
    [query, results, tree, matches, collapsed, treeOpen],
  );
  const counts = useMemo(() => entryCounts(tree), [tree]);
  /** Vault a new entry goes to: the open shared tab if this user may write there. */
  const writable = shared.filter((v) => roleAtLeast(v.role, "editor"));
  const defaultVault = writable.some((v) => v.id === activeTab) ? activeTab : null;

  function chooseTab(next: string) {
    setTab(next);
    saveTab(next);
    setSelectedKey(null);
    setChosen(false);
    keepKeyboard();
  }

  // Keys that must work wherever the focus is (also after a mouse click left it on the
  // page): Esc leaves a sub-screen, then clears the search, then hides the panel; arrows
  // and Enter drive the list.
  const latest = useRef({ editing, onKeyDown });
  latest.current = { editing, onKeyDown };
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (e.defaultPrevented || target?.tagName === "SELECT") return;
      const { editing: open, onKeyDown: listKeys } = latest.current;
      // Ctrl+G: the password generator, from the list (also from the search box).
      if (!open && e.ctrlKey && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "g") {
        e.preventDefault();
        setEditing({ kind: "generator" });
        return;
      }
      if (open) {
        if (e.key === "Escape") {
          e.preventDefault();
          setEditing(null);
        }
        return;
      }
      if (target === search.current) return; // the search box handles its own keys
      const typing = target?.closest("input, textarea, select");
      if (!typing && ["Escape", "ArrowDown", "ArrowUp", "Enter"].includes(e.key)
        && !(e.key === "Enter" && target?.closest("button"))) {
        listKeys(e);
        search.current?.focus({ preventScroll: true });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Back from a sub-screen: the keyboard belongs to the search box again.
  useEffect(() => {
    if (!editing) search.current?.focus({ preventScroll: true });
  }, [editing]);

  function setAllCollapsed(collapse: boolean) {
    const next = new Set(collapse ? tree.filter((i) => i.kind === "folder").map((i) => i.id) : []);
    saveCollapsed(next);
    setCollapsed(next);
    search.current?.focus({ preventScroll: true });
  }

  const treeTools = (
    <span className="tree-tools">
      <button type="button" className="icon tiny" title={t("panel-expand-all")} aria-label={t("panel-expand-all")}
        onClick={() => setAllCollapsed(false)}>
        <Icon name="expandAll" size={14} />
      </button>
      <button type="button" className="icon tiny" title={t("panel-collapse-all")} aria-label={t("panel-collapse-all")}
        onClick={() => setAllCollapsed(true)}>
        <Icon name="collapseAll" size={14} />
      </button>
    </span>
  );
  const hasFolders = tree.some((i) => i.kind === "folder");
  const matchCount = query.trim() ? 0 : matches.length;
  const hasMatches = matchCount !== 0;
  const sapMissing = !query.trim() && !!context?.sap && matches.length === 0;
  const windowLabel = context?.sap ? `SAP ${context.sap.sid}` : context?.process || context?.title || "";
  const entries = rows.filter((r) => r.item.kind === "entry");
  const selected = selectedIndex(entries.map((r) => r.key), selectedKey);
  function select(index: number, explicit: boolean) {
    const row = entries[index];
    if (!row) return;
    setSelectedKey(row.key);
    if (explicit) setChosen(true);
  }
  const folders = items.filter((i) => i.kind === "folder");

  async function copy(item: ItemDto, key: string, secret: boolean) {
    try {
      if (secret) await api.copySecret(item.id, key);
      else await api.copyField(item.id, key);
      toast(t("toast-copied", { seconds: status.clipboardClearSeconds }));
    } catch (err) {
      toast(errorText(errorCode(err)));
    }
  }

  async function fill(item: ItemDto) {
    try {
      await api.autoType(item.id);
    } catch (err) {
      toast(errorText(errorCode(err)));
    }
  }

  function onKeyDown(e: Pick<KeyboardEvent, "key" | "shiftKey" | "ctrlKey" | "altKey" | "preventDefault">) {
    const current = entries[selected]?.item;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      // Without a suggestion the first press only picks the top row (see `enterTarget`).
      const step = chosen || hasMatches || query.trim() ? 1 : 0;
      select(Math.min(selected + step, Math.max(entries.length - 1, 0)), true);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      select(Math.max(selected - 1, 0), true);
    } else if (e.key === "Enter" && current && !e.shiftKey && !e.ctrlKey && !e.altKey) {
      e.preventDefault();
      const stands = choiceStands(entries.map((r) => r.key), selectedKey, chosen);
      const target = enterTarget(entries, selected, { chosen: stands, hasMatches, searching: !!query.trim() });
      if (target) void fill(target.item);
      else toast(t("panel-choose-first"));
    } else if (e.key === "Escape") {
      e.preventDefault();
      if (query) setQuery("");
      else void api.hidePanel();
    }
  }

  // Locking hides the panel: the user is done with it for now.
  async function lock() {
    await api.lock().catch(() => undefined);
    await api.hidePanel().catch(() => undefined);
    onLock();
  }

  async function saved(message: string) {
    setEditing(null);
    toast(message);
    await reload();
    search.current?.focus();
  }

  if (editing?.kind === "entry") {
    return <EntryEditor item={editing.item} draft={editing.draft} folders={folders} window={context}
      vaults={writable} defaultVault={defaultVault}
      onDone={(m) => void saved(m)} onCancel={() => setEditing(null)} />;
  }
  if (editing?.kind === "settings") {
    return <SettingsView initialTab={editing.tab} onClose={() => setEditing(null)} onInfoChanged={onInfoChanged}
      onExportAll={() => setEditing({ kind: "export", folder: null })}
      onImport={() => setEditing({ kind: "import" })}
      onPasswordChanged={onRecoveryKey}
      onLicenses={() => setEditing({ kind: "licenses" })}
      onReset={() => { setEditing(null); onLock(); }} />;
  }
  if (editing?.kind === "generator") {
    return <GeneratorView onClose={() => setEditing(null)}
      onNewEntry={(password) => setEditing({ kind: "entry", item: null, draft: { name: "", windowRules: [], password } })} />;
  }
  if (editing?.kind === "licenses") {
    return <LicensesView onClose={() => setEditing({ kind: "settings", tab: "about" })} />;
  }
  if (editing?.kind === "export") {
    return <ExportView folder={editing.folder} onClose={() => setEditing(null)} />;
  }
  if (editing?.kind === "import") {
    return <ImportView folders={folders.filter((f) => !f.vault)} onClose={() => setEditing(null)} onDone={(m) => void saved(m)} />;
  }
  if (editing?.kind === "folder") {
    const folderId = editing.item?.id;
    const contents = folderId
      ? { entries: entryCounts(items).get(folderId) ?? 0, empty: !items.some((i) => i.parentId === folderId) }
      : { entries: 0, empty: true };
    return <FolderEditor item={editing.item} contents={contents} folders={folders} vaults={shared} defaultVault={defaultVault}
      onDone={(m) => void saved(m)} onCancel={() => setEditing(null)}
      onExport={(folder) => setEditing({ kind: "export", folder })} />;
  }

  let entryIndex = -1;
  return (
    <div className="main">
      <header className="toolbar" data-tauri-drag-region>
        <div className="search">
          <Icon name="search" />
          <input ref={search} type="search" value={query} spellCheck={false}
            aria-label={t("panel-search-label")} placeholder={t("panel-search-placeholder")}
            onChange={(e) => setQuery(e.target.value)} onKeyDown={onKeyDown} />
        </div>
        <button className="icon" title={t("panel-add-entry")} aria-label={t("panel-add-entry")}
          onClick={() => setEditing({ kind: "entry", item: null })}>
          <Icon name="plus" />
        </button>
        <button className="icon" title={t("settings-open")} aria-label={t("settings-open")}
          onClick={() => setEditing({ kind: "settings" })}>
          <Icon name="settings" />
        </button>
        <button className="icon" title={t("panel-lock")} aria-label={t("panel-lock")} onClick={() => void lock()}>
          <Icon name="lock" />
        </button>
      </header>

      {tabs.length > 0 && (
        <nav className="vault-tabs" role="tablist" aria-label={t("vault-tabs")}>
          {tabs.map((v) => (
            <button key={v.id} type="button" role="tab" aria-selected={activeTab === v.id}
              className={activeTab === v.id ? "tab active" : "tab"} onClick={() => chooseTab(v.id)}>
              {v.name}
            </button>
          ))}
        </nav>
      )}

      <ul className="list" role="listbox" aria-label={t("panel-search-label")}>
        {sapMissing && context?.sap && (
          <li className="section">
            <button type="button" className="link add-field" onClick={() => setEditing({
              kind: "entry",
              item: null,
              draft: { name: context.sap?.sid ?? "", windowRules: [context.suggestedRule] },
            })}>
              <Icon name="plus" size={14} /> {t("panel-sap-missing", { sid: context.sap.sid })}
            </button>
          </li>
        )}
        {rows.length === 0 && !sapMissing && (
          <li className="empty">{query.trim() ? t("panel-no-results") : t("panel-empty")}</li>
        )}
        {hasMatches && (
          <li className="section">
            <Icon name="type" size={14} />
            <span className="grow">{t("panel-for-window", { window: windowLabel })}</span>
          </li>
        )}
        {rows.slice(0, matchCount).map(({ item, depth, key }) => (
          <Fragment key={key}>{renderRow(item, depth, key)}</Fragment>
        ))}
        {hasMatches && (
          <li className="section">
            <button type="button" className="section-toggle" aria-expanded={treeOpen}
              onClick={() => {
                setTreeOpen((open) => !open);
                keepKeyboard();
              }}>
              <Icon name={treeOpen ? "chevronDown" : "chevronRight"} size={14} />
              {t("panel-all-entries")}
            </button>
            {treeOpen && hasFolders && treeTools}
          </li>
        )}
        {!hasMatches && !query.trim() && hasFolders && <li className="section tools-row">{treeTools}</li>}
        {rows.slice(matchCount).map(({ item, depth, key }) => (
          <Fragment key={key}>{renderRow(item, depth, key)}</Fragment>
        ))}
      </ul>
      <footer className="hints">
        <span>{t("panel-keys-hint")}</span>
        <button type="button" className="link hint-link" title={t("generator-shortcut")}
          onClick={() => setEditing({ kind: "generator" })}>
          <Icon name="wand" size={12} /> {t("generator-title")}
        </button>
      </footer>
    </div>
  );

  function renderRow(item: ItemDto, depth: number, key: string) {
    if (item.kind === "folder") {
      const isCollapsed = !query.trim() && collapsed.has(item.id);
      const group = item.id.startsWith(GROUP_PREFIX);
      const groupVault = group ? shared.find((v) => GROUP_PREFIX + v.id === item.id) : undefined;
      return (
        <li className={group ? "folder vault-group" : "folder"} style={{ paddingInlineStart: `${12 + depth * 14}px` }}>
          <button type="button" className="folder-toggle grow" aria-expanded={!isCollapsed}
            onClick={() => {
              toggleFolder(item.id);
              keepKeyboard();
            }}>
            <Icon name={isCollapsed ? "chevronRight" : "chevronDown"} size={14} />
            <Icon name={group ? "shield" : "folder"} size={16} />
            <span className="grow">{item.name}</span>
            {isCollapsed && <span className="count">{counts.get(item.id) ?? 0}</span>}
          </button>
          {groupVault?.error && (
            <span className="sync-error" title={errorText(groupVault.error)}>
              <Icon name="close" size={12} />
            </span>
          )}
          {groupVault && (
            <button className="icon small" title={t("shared-manage")} aria-label={t("shared-manage")}
              onClick={() => void api.openSharing(groupVault.id)}>
              <Icon name="settings" size={14} />
            </button>
          )}
          {!group && item.canEdit && (
            <button className="icon small" title={t("folder-edit")} aria-label={t("folder-edit")}
              onClick={() => setEditing({ kind: "folder", item })}>
              <Icon name="edit" size={14} />
            </button>
          )}
        </li>
      );
    }
    entryIndex += 1;
    const index = entryIndex;
    const username = item.fields.find((f) => f.key === "username")?.value;
    const hasPassword = item.secretKeys.includes("password");
    const extraFields = item.fields.filter((f) => f.key !== "username");
    const extraSecrets = item.secretKeys.filter((k) => k !== "password");
    const hasDetails = extraFields.length > 0 || extraSecrets.length > 0 || !!item.notes;
    const open = expanded === key;
    return (
      <li role="option" aria-selected={index === selected}
        className={index === selected ? "entry selected" : "entry"}
        style={{ paddingInlineStart: `${12 + depth * 14}px` }}
        onMouseEnter={() => select(index, false)}>
        <div className="entry-main">
          <button type="button" className="entry-text" aria-expanded={hasDetails ? open : undefined}
            title={hasDetails ? t("entry-details") : undefined}
            onClick={() => {
              if (hasDetails) setExpanded(open ? null : key);
              select(index, true);
              keepKeyboard();
            }}>
            <span className="entry-name">{item.name}</span>
            <span className="entry-meta">
              {(query.trim() || key !== item.id) && item.vault && <span className="badge">{vaultNames.get(item.vault)}</span>}
              {(query.trim() || key !== item.id) && item.path.length > 0 && <span>{item.path.join(" › ")}</span>}
              {username && <span>{username}</span>}
              {item.secretPolicy === "never" && <span>{t("entry-password-not-stored")}</span>}
            </span>
          </button>
          {(username || hasPassword) && (
            <button className="icon" title={t("entry-autotype")} aria-label={t("entry-autotype")}
              onClick={() => void fill(item)}>
              <Icon name="type" />
            </button>
          )}
          {username && (
            <button className="icon" title={t("entry-copy-username")} aria-label={t("entry-copy-username")}
              onClick={() => void copy(item, "username", false)}>
              <Icon name="user" />
            </button>
          )}
          {hasPassword && (
            <button className="icon accent" title={t("entry-copy-password")} aria-label={t("entry-copy-password")}
              onClick={() => void copy(item, "password", true)}>
              <Icon name="key" />
            </button>
          )}
          {item.canEdit && (
            <button className="icon" title={t("entry-edit")} aria-label={t("entry-edit")}
              onClick={() => setEditing({ kind: "entry", item })}>
              <Icon name="edit" />
            </button>
          )}
        </div>
        {open && (
          <dl className="entry-details">
            {extraFields.map((f) => (
              <div key={f.key} className="detail">
                <dt>{fieldLabel(f.key, t)}</dt>
                <dd>{f.value}</dd>
                <button className="icon small" title={t("entry-copy-value", { field: fieldLabel(f.key, t) })}
                  aria-label={t("entry-copy-value", { field: fieldLabel(f.key, t) })}
                  onClick={() => void copy(item, f.key, false)}>
                  <Icon name="copy" size={14} />
                </button>
              </div>
            ))}
            {extraSecrets.map((k) => (
              <div key={k} className="detail">
                <dt>{k}</dt>
                <dd className="masked">••••••••</dd>
                <button className="icon small" title={t("entry-copy-value", { field: k })}
                  aria-label={t("entry-copy-value", { field: k })}
                  onClick={() => void copy(item, k, true)}>
                  <Icon name="copy" size={14} />
                </button>
              </div>
            ))}
            {item.notes && <p className="notes">{item.notes}</p>}
          </dl>
        )}
      </li>
    );
  }
}
