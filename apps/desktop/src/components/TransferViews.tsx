// Export (share package or CSV) and import screens. File dialogs open in the core.

import { useState, type FormEvent } from "react";
import { api, errorCode, type ImportChoice, type ItemDto } from "../api";
import { useApp } from "../context";
import { EditorHeader } from "./Editors";
import { NewPasswordFields, useNewPassword } from "./NewPassword";

type Format = "package" | "csv";

export function ExportView({ folder, onClose }: { folder: ItemDto | null; onClose: () => void }) {
  const { t, toast, errorText } = useApp();
  const [format, setFormat] = useState<Format>("package");
  const password = useNewPassword("share");
  // Both formats need the master password again (audit D-3).
  const [master, setMaster] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function chooseFormat(next: Format) {
    setFormat(next);
    password.clear();
    setError(null);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (format === "package" && !password.check()) return;
    setBusy(true);
    try {
      const saved =
        format === "package"
          ? await api.exportPackage(folder?.id ?? null, master, password.value)
          : await api.exportCsv(folder?.id ?? null, master);
      if (saved) {
        password.clear();
        setMaster("");
        toast(t("toast-exported"));
        onClose();
      }
    } catch (err) {
      setError(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  const title = folder ? t("transfer-export-title", { name: folder.name }) : t("transfer-export-all-title");
  return (
    <form className="editor" onSubmit={submit} onKeyDown={(e) => e.key === "Escape" && onClose()}>
      <EditorHeader title={title} onCancel={onClose} />
      <div className="editor-body">
        <fieldset className="choice">
          <legend>{t("transfer-format")}</legend>
          <label className="check">
            <input type="radio" name="format" checked={format === "package"}
              onChange={() => chooseFormat("package")} />
            <span>{t("transfer-format-package")}</span>
          </label>
          <label className="check">
            <input type="radio" name="format" checked={format === "csv"}
              onChange={() => chooseFormat("csv")} />
            <span>{t("transfer-format-csv")}</span>
          </label>
        </fieldset>

        {format === "package" ? (
          <>
            <NewPasswordFields state={password} label={t("transfer-share-password")} confirmLabel={t("transfer-share-confirm")} />
            <p className="notice">{t("transfer-share-hint")}</p>
            <p className="hint">{t("transfer-package-master-hint")}</p>
          </>
        ) : (
          <p className="warning" role="note">{t("transfer-csv-warning")}</p>
        )}
        <label className="field">
          <span>{t("transfer-master-password")}</span>
          <input type="password" autoComplete="current-password" value={master}
            onChange={(e) => setMaster(e.target.value)} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
      </div>
      <footer className="editor-actions">
        <span className="grow" />
        <button type="button" className="secondary" onClick={onClose}>{t("editor-cancel")}</button>
        <button type="submit" className="primary"
          disabled={busy || !master || (format === "package" && !password.value)}>{t("transfer-export-submit")}</button>
      </footer>
    </form>
  );
}

export function ImportView({ folders, onClose, onDone }: {
  folders: ItemDto[];
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const { t, errorText } = useApp();
  const [choice, setChoice] = useState<ImportChoice | null>(null);
  const [password, setPassword] = useState("");
  const [target, setTarget] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function choose() {
    setError(null);
    try {
      const picked = await api.chooseImport();
      if (picked) setChoice(picked);
    } catch (err) {
      setError(errorText(errorCode(err)));
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!choice) return;
    setBusy(true);
    setError(null);
    try {
      const summary = await api.importFile(choice.kind === "package" ? password : null, target);
      setPassword("");
      const counts = { entries: summary.entries, folders: summary.folders, updated: summary.updated };
      onDone(summary.updated > 0 ? t("toast-imported-updated", counts) : t("toast-imported", counts));
    } catch (err) {
      setError(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="editor" onSubmit={submit} onKeyDown={(e) => e.key === "Escape" && onClose()}>
      <EditorHeader title={t("transfer-import-title")} onCancel={onClose} />
      <div className="editor-body">
        <p className="hint">{t("transfer-import-hint")}</p>
        <div className="with-button">
          <kbd className="hotkey" translate="no">{choice?.fileName ?? ""}</kbd>
          <button type="button" className="secondary" onClick={() => void choose()}>
            {t("transfer-import-choose")}
          </button>
        </div>
        {choice?.kind === "package" && (
          <label className="field">
            <span>{t("transfer-share-password")}</span>
            <input type="password" autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
        )}
        <label className="field">
          <span>{t("transfer-import-target")}</span>
          <select value={target ?? ""} onChange={(e) => setTarget(e.target.value || null)}>
            <option value="">{t("editor-folder-none")}</option>
            {folders.map((f) => (
              <option key={f.id} value={f.id}>{[...f.path, f.name].join(" › ")}</option>
            ))}
          </select>
        </label>
        {error && <p className="error" role="alert">{error}</p>}
      </div>
      <footer className="editor-actions">
        <span className="grow" />
        <button type="button" className="secondary" onClick={onClose}>{t("editor-cancel")}</button>
        <button type="submit" className="primary"
          disabled={busy || !choice || (choice.kind === "package" && !password)}>
          {t("transfer-import-submit")}
        </button>
      </footer>
    </form>
  );
}
