// Entry and folder editors.
//
// An entry is: name, folder, username, password, "never store" policy, any number of
// user-defined fields (label + value, optionally hidden) and notes.

import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  api, errorCode, roleAtLeast, type AutoTypeMode, type ItemDto, type SecretPolicy, type SharedVault,
  type WindowContext, type WindowRule,
} from "../api";
import { useApp } from "../context";
import { DEFAULT_TEMPLATE, fieldLabel, folderDescendants, ruleLabel } from "../model";
import { GeneratorBox } from "./GeneratorView";
import { Icon } from "./Icon";

/** Select value that stands for "create a new folder". Never a valid item id (hex). */
export const NEW_FOLDER = "new";

function FolderSelect({ folders, value, exclude, allowNew, onChange }: {
  folders: ItemDto[];
  value: string | null;
  exclude?: string;
  allowNew?: boolean;
  onChange: (id: string | null) => void;
}) {
  const { t } = useApp();
  const below = exclude ? folderDescendants(folders, exclude) : new Set<string>();
  return (
    <select value={value ?? ""} onChange={(e) => onChange(e.target.value || null)}>
      <option value="">{t("editor-folder-none")}</option>
      {allowNew && <option value={NEW_FOLDER}>{t("editor-folder-new")}</option>}
      {folders
        // A folder cannot move into itself or below itself (audit D-16).
        .filter((f) => !exclude || (f.id !== exclude && !below.has(f.id)))
        .map((f) => (
          <option key={f.id} value={f.id}>
            {[...f.path, f.name].join(" › ")}
          </option>
        ))}
    </select>
  );
}

export function EditorHeader({ title, onCancel }: { title: string; onCancel: () => void }) {
  const { t } = useApp();
  return (
    <header className="editor-header" data-tauri-drag-region>
      <h1 data-tauri-drag-region>{title}</h1>
      <button type="button" className="icon" title={t("editor-cancel")} aria-label={t("editor-cancel")} onClick={onCancel}>
        <Icon name="close" />
      </button>
    </header>
  );
}

/** One user-defined field row in the editor. */
interface FieldRow {
  uid: number;
  label: string;
  value: string;
  hidden: boolean;
  /** Hidden value already stored in the vault (its value is never sent to the UI). */
  stored: boolean;
}

let nextUid = 1;

const EMPTY_FOLDER: ItemDto = {
  id: "", kind: "folder", name: "", parentId: null, path: [], template: null, fields: [], notes: null,
  secretPolicy: "store", secretKeys: [], windowRules: [], autoType: "standard", vault: null, canEdit: true,
};

/** Choose where a new item goes: the personal vault or a shared vault (ADR 0017). */
function VaultSelect({ vaults, value, onChange }: {
  vaults: SharedVault[];
  value: string | null;
  onChange: (vault: string | null) => void;
}) {
  const { t } = useApp();
  return (
    <label className="field">
      <span>{t("editor-vault")}</span>
      <select value={value ?? ""} onChange={(e) => onChange(e.target.value || null)}>
        <option value="">{t("vault-personal")}</option>
        {vaults.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
      </select>
    </label>
  );
}

/** One window rule row in the editor (ADR 0016). */
interface RuleRow {
  uid: number;
  process: string;
  title: string;
}

/** Rules to save: trimmed, rows with neither part dropped. */
export function rulesToSave(rows: { process: string; title: string }[]) {
  return rows
    .map((r) => ({ process: r.process.trim() || null, title: r.title.trim() || null }))
    .filter((r) => r.process || r.title);
}

function initialRows(item: ItemDto | null, t: (id: string) => string): FieldRow[] {
  if (!item) return [];
  const visible = item.fields
    .filter((f) => f.key !== "username")
    // Built-in keys from earlier builds are shown (and saved) with their translated label.
    .map((f) => ({ uid: nextUid++, label: fieldLabel(f.key, t), value: f.value, hidden: false, stored: false }));
  const hidden = item.secretKeys
    .filter((k) => k !== "password")
    .map((k) => ({ uid: nextUid++, label: k, value: "", hidden: true, stored: true }));
  return [...visible, ...hidden];
}

/** Values for a new entry, e.g. from "No entry for TST yet". */
export interface EntryDraft {
  name: string;
  windowRules: WindowRule[];
  /** From the generator's "Save as a new entry". */
  password?: string;
}

export function EntryEditor({ item, draft, folders: allFolders, window: from, vaults, defaultVault, onDone, onCancel }: {
  item: ItemDto | null;
  draft?: EntryDraft;
  folders: ItemDto[];
  /** Shared vaults this user may write to. */
  vaults: SharedVault[];
  /** Vault preselected for a new entry. */
  defaultVault: string | null;
  /** The window the panel was opened from, offered as a rule. */
  window: WindowContext | null;
  onDone: (message: string) => void;
  onCancel: () => void;
}) {
  const { t, errorText, ask } = useApp();
  const [name, setName] = useState(item?.name ?? draft?.name ?? "");
  // An existing item stays in its vault; a new one goes where the user chooses.
  const [vault, setVault] = useState<string | null>(item ? item.vault : defaultVault);
  const [parentId, setParentId] = useState<string | null>(item?.parentId ?? null);
  const [newFolder, setNewFolder] = useState("");
  // Folders created from this editor (kept selectable if saving the entry fails).
  const [created, setCreated] = useState<ItemDto[]>([]);
  const folders = [...allFolders, ...created].filter((f) => (f.vault ?? null) === vault && f.canEdit !== false);
  const [advanced, setAdvanced] = useState(false);
  const [username, setUsername] = useState(item?.fields.find((f) => f.key === "username")?.value ?? "");
  const [password, setPassword] = useState(draft?.password ?? "");
  const [showPassword, setShowPassword] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [policy, setPolicy] = useState<SecretPolicy>(item?.secretPolicy ?? "store");
  const [autoType, setAutoType] = useState<AutoTypeMode>(item?.autoType ?? "standard");
  const [rows, setRows] = useState<FieldRow[]>(() => initialRows(item, t));
  const [removed, setRemoved] = useState<string[]>([]);
  const [notes, setNotes] = useState(item?.notes ?? "");
  const [rules, setRules] = useState<RuleRow[]>(() =>
    (item?.windowRules ?? draft?.windowRules ?? [])
      .map((r) => ({ uid: nextUid++, process: r.process ?? "", title: r.title ?? "" })));
  const [error, setError] = useState<string | null>(null);
  const first = useRef<HTMLInputElement>(null);
  const lastLabel = useRef<HTMLInputElement>(null);
  useEffect(() => first.current?.focus(), []);

  const update = (uid: number, patch: Partial<FieldRow>) =>
    setRows((rs) => rs.map((r) => (r.uid === uid ? { ...r, ...patch } : r)));

  function addRow() {
    setRows((rs) => [...rs, { uid: nextUid++, label: "", value: "", hidden: false, stored: false }]);
    window.setTimeout(() => lastLabel.current?.focus(), 0);
  }

  const updateRule = (uid: number, patch: Partial<RuleRow>) =>
    setRules((rs) => rs.map((r) => (r.uid === uid ? { ...r, ...patch } : r)));
  const addRule = (process = "", title = "") =>
    setRules((rs) => [...rs, { uid: nextUid++, process, title }]);

  function removeRow(row: FieldRow) {
    if (row.stored) setRemoved((r) => [...r, row.label]);
    setRows((rs) => rs.filter((r) => r.uid !== row.uid));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const used = rows.filter((r) => r.label.trim() || r.value.trim());
    const fields = [
      ...(username.trim() ? [{ key: "username", value: username }] : []),
      ...used.filter((r) => !r.hidden).map((r) => ({ key: r.label.trim(), value: r.value })),
    ];
    const secrets: Record<string, string> = {};
    if (policy === "store") {
      if (password) secrets.password = password;
      // A stored hidden value with an empty box stays unchanged in the vault.
      for (const r of used.filter((r) => r.hidden && r.value)) secrets[r.label.trim()] = r.value;
    }
    // Fields that became visible or were renamed no longer belong in the secret store.
    const keptHidden = new Set(used.filter((r) => r.hidden).map((r) => r.label.trim()));
    const storedHidden = (item?.secretKeys ?? []).filter((k) => k !== "password");
    const removedSecrets = [...new Set([...removed, ...storedHidden.filter((k) => !keptHidden.has(k))])];
    try {
      let folderId = parentId;
      if (parentId === NEW_FOLDER) {
        const folderName = newFolder.trim();
        if (!folderName) {
          setError(errorText("nameRequired"));
          return;
        }
        const id = await api.saveFolderIn(vault, { id: null, name: folderName, parentId: null });
        setCreated((c) => [...c, { ...EMPTY_FOLDER, id, name: folderName, vault }]);
        setParentId(id);
        folderId = id;
      }
      await api.saveEntryIn(vault, {
        id: item?.id ?? null,
        name,
        parentId: folderId,
        template: item?.template ?? DEFAULT_TEMPLATE,
        fields,
        notes: notes || null,
        secretPolicy: policy,
        secrets,
        removedSecrets,
        windowRules: rulesToSave(rules),
        autoType,
      });
      setPassword("");
      onDone(t("toast-saved"));
    } catch (err) {
      setError(errorText(errorCode(err)));
    }
  }

  async function remove() {
    if (!item) return;
    if (!(await ask({
      title: t("entry-delete-title"),
      message: t("editor-confirm-delete", { name: item.name }),
      confirm: t("editor-delete"),
    }))) return;
    try {
      await api.deleteItem(item.id);
      onDone(t("toast-deleted"));
    } catch (err) {
      setError(errorText(errorCode(err)));
    }
  }

  return (
    <form className="editor" onSubmit={submit} onKeyDown={(e) => e.key === "Escape" && onCancel()}>
      <EditorHeader title={item ? t("editor-edit-entry") : t("editor-new-entry")} onCancel={onCancel} />
      <div className="editor-body">
        {!item && vaults.length > 0 && (
          <VaultSelect vaults={vaults} value={vault} onChange={(v) => {
            setVault(v);
            setParentId(null);
          }} />
        )}
        <div className="row">
          <label className="field">
            <span>{t("editor-name")}</span>
            <input ref={first} value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            <span>{t("editor-folder")}</span>
            <FolderSelect folders={folders} value={parentId} allowNew onChange={setParentId} />
          </label>
        </div>
        {parentId === NEW_FOLDER && (
          <label className="field">
            <span>{t("editor-folder-new-name")}</span>
            <input value={newFolder} autoFocus onChange={(e) => setNewFolder(e.target.value)} />
          </label>
        )}
        <label className="field">
          <span>{t("editor-username")}</span>
          <input value={username} spellCheck={false} autoComplete="off" onChange={(e) => setUsername(e.target.value)} />
        </label>
        {policy === "store" && (
          <label className="field">
            <span>{t("editor-password")}</span>
            <div className="with-button">
              <input type={showPassword ? "text" : "password"} autoComplete="new-password" spellCheck={false}
                value={password} onChange={(e) => setPassword(e.target.value)}
                placeholder={item?.secretKeys.includes("password") ? t("editor-password-keep") : ""} />
              <button type="button" className="icon" title={t("editor-show-password")}
                aria-label={t("editor-show-password")} aria-pressed={showPassword}
                onClick={() => setShowPassword((s) => !s)}>
                <Icon name="eye" />
              </button>
              <button type="button" className="icon" title={t("generator-open")}
                aria-label={t("generator-open")} aria-expanded={generating}
                onClick={() => setGenerating((g) => !g)}>
                <Icon name="wand" />
              </button>
            </div>
          </label>
        )}
        {policy === "store" && generating && (
          <GeneratorBox onClose={() => setGenerating(false)} onUse={(value) => {
            setPassword(value);
            setGenerating(false);
          }} />
        )}
        <label className="check">
          <input type="checkbox" checked={policy === "never"}
            onChange={(e) => setPolicy(e.target.checked ? "never" : "store")} />
          <span>{t("editor-never-store")}</span>
        </label>
        <label className="field">
          <span>{t("editor-autotype")}</span>
          <select value={autoType} onChange={(e) => setAutoType(e.target.value as AutoTypeMode)}>
            <option value="standard">{t("editor-autotype-standard")}</option>
            <option value="twoStep">{t("editor-autotype-two-step")}</option>
            <option value="passwordOnly">{t("editor-autotype-password-only")}</option>
          </select>
        </label>

        {rows.map((row, i) => (
          <div className="custom-field" key={row.uid}>
            <input className="custom-label" ref={i === rows.length - 1 ? lastLabel : undefined}
              value={row.label} readOnly={row.stored} spellCheck={false}
              aria-label={t("editor-field-label")} placeholder={t("editor-field-label")}
              onChange={(e) => update(row.uid, { label: e.target.value })} />
            <input className="custom-value" type={row.hidden ? "password" : "text"} value={row.value}
              spellCheck={false} autoComplete="off" aria-label={t("editor-field-value")}
              placeholder={row.stored ? t("editor-hidden-keep") : t("editor-field-value")}
              onChange={(e) => update(row.uid, { value: e.target.value })} />
            <label className="check small" title={t("editor-field-hidden")}>
              <input type="checkbox" checked={row.hidden} disabled={row.stored || policy === "never"}
                onChange={(e) => update(row.uid, { hidden: e.target.checked })} />
              <span>{t("editor-field-hidden")}</span>
            </label>
            <button type="button" className="icon small" title={t("editor-field-remove")}
              aria-label={t("editor-field-remove")} onClick={() => removeRow(row)}>
              <Icon name="close" size={14} />
            </button>
          </div>
        ))}
        <button type="button" className="link add-field" onClick={addRow}>
          <Icon name="plus" size={14} /> {t("editor-add-field")}
        </button>

        <fieldset className="choice">
          <legend>{t("editor-window-rules")}</legend>
          {rules.length === 0 && <p className="hint">{t("editor-window-none")}</p>}
          {!advanced && rules.length > 0 && (
            <ul className="chips">
              {rules.map((rule) => (
                <li key={rule.uid} className="chip">
                  <span>{ruleLabel(rule, t)}</span>
                  <button type="button" className="icon small" title={t("editor-window-remove")}
                    aria-label={t("editor-window-remove")}
                    onClick={() => setRules((rs) => rs.filter((r) => r.uid !== rule.uid))}>
                    <Icon name="close" size={12} />
                  </button>
                </li>
              ))}
            </ul>
          )}
          {advanced && (
            <>
              <p className="hint">{t("editor-window-pattern-hint")}</p>
              {rules.map((rule) => (
                <div className="rule-row" key={rule.uid}>
                  <input value={rule.process} spellCheck={false} autoComplete="off"
                    aria-label={t("editor-window-process")} placeholder={t("editor-window-process")}
                    onChange={(e) => updateRule(rule.uid, { process: e.target.value })} />
                  <input value={rule.title} spellCheck={false} autoComplete="off"
                    aria-label={t("editor-window-title")} placeholder={t("editor-window-title")}
                    onChange={(e) => updateRule(rule.uid, { title: e.target.value })} />
                  <button type="button" className="icon small" title={t("editor-window-remove")}
                    aria-label={t("editor-window-remove")}
                    onClick={() => setRules((rs) => rs.filter((r) => r.uid !== rule.uid))}>
                    <Icon name="close" size={14} />
                  </button>
                </div>
              ))}
            </>
          )}
          <div className="rule-actions">
            {from && (
              <button type="button" className="link add-field" title={`${from.process} · ${from.title}`}
                onClick={() => addRule(from.suggestedRule.process ?? "", from.suggestedRule.title ?? "")}>
                <Icon name="plus" size={14} /> {t("editor-window-link")}
              </button>
            )}
            {advanced && (
              <button type="button" className="link add-field" onClick={() => addRule()}>
                <Icon name="plus" size={14} /> {t("editor-window-add")}
              </button>
            )}
            <button type="button" className="link add-field" aria-pressed={advanced}
              onClick={() => setAdvanced((a) => !a)}>
              {t("editor-window-advanced")}
            </button>
          </div>
        </fieldset>

        <label className="field">
          <span>{t("editor-notes")}</span>
          <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
      </div>
      <footer className="editor-actions">
        {item && (
          <button type="button" className="danger" onClick={() => void remove()}>{t("editor-delete")}</button>
        )}
        <span className="grow" />
        <button type="button" className="secondary" onClick={onCancel}>{t("editor-cancel")}</button>
        <button type="submit" className="primary">{t("editor-save")}</button>
      </footer>
    </form>
  );
}

type FolderStep = "edit" | "copy" | "move";

/**
 * Folder editor. The form (name, parent) has its own Save; actions on the folder (export,
 * copy or move to a shared vault) are separate steps with their own single button, so a
 * choice made for an action is never mistaken for something "Save" applies.
 */
export function FolderEditor({ item, contents, folders: allFolders, vaults, defaultVault, onDone, onCancel, onExport }: {
  item: ItemDto | null;
  /** What the folder holds: entries anywhere below it, and whether it has no children. */
  contents: { entries: number; empty: boolean };
  folders: ItemDto[];
  /** All shared vaults (writable ones are offered for new folders and copies). */
  vaults: SharedVault[];
  defaultVault: string | null;
  onDone: (message: string) => void;
  onCancel: () => void;
  onExport: (folder: ItemDto) => void;
}) {
  const { t, errorText, ask } = useApp();
  const [step, setStep] = useState<FolderStep>("edit");
  const [name, setName] = useState(item?.name ?? "");
  const [vault, setVault] = useState<string | null>(item ? item.vault : defaultVault);
  const [parentId, setParentId] = useState<string | null>(item?.parentId ?? null);
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const first = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (step === "edit") first.current?.focus();
  }, [step]);
  const folders = allFolders.filter((f) => (f.vault ?? null) === vault);
  const writable = vaults.filter((v) => roleAtLeast(v.role, "editor"));
  // Copies become top-level folders (units): organizers and admins only.
  const targets = vaults.filter((v) => roleAtLeast(v.role, "organiser"));
  const personal = item !== null && !item.vault;
  // A shared folder is taken out of its vault by that vault's admins only.
  const exportable = personal || vaults.some((v) => v.id === item?.vault && v.role === "admin");

  function open(next: FolderStep) {
    setError(null);
    setTarget(targets.length === 1 ? (targets[0]?.id ?? "") : "");
    setStep(next);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api.saveFolderIn(vault, { id: item?.id ?? null, name, parentId });
      onDone(t("toast-saved"));
    } catch (err) {
      setError(errorText(errorCode(err)));
    }
  }

  async function transfer(e: FormEvent) {
    e.preventDefault();
    if (!item || !target) return;
    const move = step === "move";
    setBusy(true);
    try {
      const count = move
        ? await api.moveFolderToShared(item.id, target)
        : await api.copyFolderToShared(item.id, target);
      onDone(t(move ? "toast-folder-moved" : "toast-folder-copied", { count }));
    } catch (err) {
      setError(errorText(errorCode(err)));
      setBusy(false);
    }
  }

  async function remove() {
    if (!item) return;
    const question = contents.empty
      ? t("editor-confirm-delete", { name: item.name })
      : t("folder-delete-tree-confirm", { name: item.name, count: contents.entries });
    if (!(await ask({ title: t("folder-delete-title"), message: question, confirm: t("editor-delete") }))) return;
    try {
      if (contents.empty) {
        await api.deleteItem(item.id);
        onDone(t("toast-deleted"));
      } else {
        const count = await api.deleteFolderTree(item.id);
        onDone(t("toast-folder-deleted", { count }));
      }
    } catch (err) {
      setError(errorText(errorCode(err)));
    }
  }

  if (item && step !== "edit") {
    const move = step === "move";
    const back = () => {
      setError(null);
      setStep("edit");
    };
    return (
      <form className="editor" onSubmit={transfer} onKeyDown={(e) => e.key === "Escape" && back()}>
        <EditorHeader title={t(move ? "folder-move-title" : "folder-copy-title")} onCancel={onCancel} />
        <div className="editor-body">
          <p>{t(move ? "folder-move-explain" : "folder-copy-explain", { name: item.name, count: contents.entries })}</p>
          <fieldset className="choice">
            <legend>{t("folder-target")}</legend>
            {targets.map((v, i) => (
              <label key={v.id} className="check">
                <input type="radio" name="target" value={v.id} checked={target === v.id} autoFocus={i === 0}
                  onChange={() => setTarget(v.id)} />
                <span>{v.name}</span>
              </label>
            ))}
          </fieldset>
          {error && <p className="error" role="alert">{error}</p>}
        </div>
        <footer className="editor-actions">
          <span className="grow" />
          <button type="button" className="secondary" onClick={back}>{t("editor-back")}</button>
          <button type="submit" className="primary" disabled={!target || busy}>
            {busy ? t("shared-working") : t(move ? "folder-move-submit" : "folder-copy-submit")}
          </button>
        </footer>
      </form>
    );
  }

  return (
    <form className="editor" onSubmit={submit} onKeyDown={(e) => e.key === "Escape" && onCancel()}>
      <EditorHeader title={item ? t("editor-edit-folder") : t("editor-new-folder")} onCancel={onCancel} />
      <div className="editor-body">
        {!item && writable.length > 0 && (
          <VaultSelect vaults={writable} value={vault} onChange={(v) => {
            setVault(v);
            setParentId(null);
          }} />
        )}
        <label className="field">
          <span>{t("editor-name")}</span>
          <input ref={first} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label className="field">
          <span>{t("folder-parent")}</span>
          <FolderSelect folders={folders} value={parentId} exclude={item?.id} onChange={setParentId} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        {item && exportable && (
          <section className="folder-actions" aria-labelledby="folder-actions-title">
            <h2 id="folder-actions-title">{t("folder-actions")}</h2>
            <button type="button" className="action-row" onClick={() => onExport(item)}>
              <Icon name="export" />
              <span className="grow">
                <strong>{t("folder-action-export")}</strong>
                <span className="muted">{t("folder-action-export-hint")}</span>
              </span>
              <Icon name="chevronRight" size={16} />
            </button>
            {personal && targets.length > 0 && (
              <>
                <button type="button" className="action-row" onClick={() => open("copy")}>
                  <Icon name="copy" />
                  <span className="grow">
                    <strong>{t("folder-action-copy")}</strong>
                    <span className="muted">{t("folder-action-copy-hint")}</span>
                  </span>
                  <Icon name="chevronRight" size={16} />
                </button>
                <button type="button" className="action-row" onClick={() => open("move")}>
                  <Icon name="move" />
                  <span className="grow">
                    <strong>{t("folder-action-move")}</strong>
                    <span className="muted">{t("folder-action-move-hint")}</span>
                  </span>
                  <Icon name="chevronRight" size={16} />
                </button>
              </>
            )}
          </section>
        )}
      </div>
      <footer className="editor-actions">
        {item && (
          <button type="button" className="danger" onClick={() => void remove()}>{t("editor-delete")}</button>
        )}
        <span className="grow" />
        <button type="button" className="secondary" onClick={onCancel}>{t("editor-cancel")}</button>
        <button type="submit" className="primary">{t("editor-save")}</button>
      </footer>
    </form>
  );
}
