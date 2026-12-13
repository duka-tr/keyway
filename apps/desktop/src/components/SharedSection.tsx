// Settings > Shared vaults (ADR 0017): list, create, join with a code, connect another
// computer of this person (show a device code here, or receive one). A device code
// moves the identity, so it always carries every shared vault: it lives here, not in
// one vault's settings. Managing members happens in the sharing window.

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorCode, type SharedVault } from "../api";
import { useApp } from "../context";
import { CodeBox } from "./SharingWindow";

type Mode = null | "create" | "join" | "device" | "link";

export function SharedSection() {
  const { t, toast, errorText } = useApp();
  const [vaults, setVaults] = useState<SharedVault[]>([]);
  const [mode, setMode] = useState<Mode>(null);
  const [name, setName] = useState("");
  const [myName, setMyName] = useState("");
  const [server, setServer] = useState("https://");
  const [token, setToken] = useState("");
  const [code, setCode] = useState("");
  const [deviceCode, setDeviceCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api.sharedVaults().then(setVaults).catch(() => setVaults([]));
  }, []);

  useEffect(() => {
    load();
    window.addEventListener("kw-shared", load);
    return () => window.removeEventListener("kw-shared", load);
  }, [load]);

  function open(next: Mode) {
    setMode(mode === next ? null : next);
    setError(null);
    setCode("");
    setDeviceCode(null);
  }

  async function showDeviceCode() {
    setBusy(true);
    setError(null);
    try {
      setDeviceCode(await api.startDeviceTransfer());
    } catch (err) {
      setError(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "create") {
        const id = await api.createSharedVault(name, server, token || null, myName);
        toast(t("toast-shared-created"));
        setName("");
        setToken("");
        await api.openSharing(id);
      } else if (mode === "join") {
        await api.joinSharedVault(code);
        toast(t("toast-shared-joined"));
      } else if (mode === "device") {
        const restored = await api.finishDeviceTransfer(code);
        toast(t("toast-device-added", { count: restored.length, names: restored.join(", ") }));
      }
      setMode(null);
      setCode("");
      load();
      window.dispatchEvent(new CustomEvent("kw-shared", { detail: [] }));
    } catch (err) {
      setError(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="settings-section">
      <h2>{t("shared-title")}</h2>
      <p className="hint">{t("shared-hint")}</p>
      {vaults.length > 0 && (
        <ul className="plain-list">
          {vaults.map((v) => (
            <li key={v.id} className="with-button">
              <span className="grow">
                <strong>{v.name}</strong>
                <span className="muted">{t("shared-vault-line", { role: t(`role-${v.role}`), count: v.members })}</span>
                {v.error && <span className="error">{errorText(v.error)}</span>}
              </span>
              <button type="button" className="secondary" onClick={() => void api.openSharing(v.id)}>
                {t("shared-manage")}
              </button>
            </li>
          ))}
        </ul>
      )}
      <div className="rule-actions">
        <button type="button" className="link add-field" aria-pressed={mode === "create"} onClick={() => open("create")}>
          {t("shared-create")}
        </button>
        <button type="button" className="link add-field" aria-pressed={mode === "join"} onClick={() => open("join")}>
          {t("shared-join")}
        </button>
        <button type="button" className="link add-field" aria-pressed={mode === "device"} onClick={() => open("device")}>
          {t("shared-device")}
        </button>
        {vaults.length > 0 && (
          <button type="button" className="link add-field" aria-pressed={mode === "link"} onClick={() => open("link")}>
            {t("shared-link")}
          </button>
        )}
      </div>
      {mode === "link" && (
        <div className="shared-form">
          <p className="hint">{t("shared-link-hint")}</p>
          <p>{t("shared-link-vaults", { names: vaults.map((v) => v.name).join(", ") })}</p>
          {deviceCode && <CodeBox code={deviceCode} />}
          {error && <p className="error" role="alert">{error}</p>}
          <div className="actions-end">
            <button type="button" className="secondary" onClick={() => setMode(null)}>
              {t(deviceCode ? "shared-link-done" : "editor-cancel")}
            </button>
            {!deviceCode && (
              <button type="button" className="primary" disabled={busy} onClick={() => void showDeviceCode()}>
                {busy ? t("shared-working") : t("shared-link-start")}
              </button>
            )}
          </div>
        </div>
      )}
      {mode && mode !== "link" && (
        <form className="shared-form" onSubmit={submit}>
          {mode === "create" ? (
            <>
              <label className="field">
                <span>{t("shared-name")}</span>
                <input value={name} autoFocus onChange={(e) => setName(e.target.value)} />
              </label>
              <label className="field">
                <span>{t("shared-my-name")}</span>
                <input value={myName} onChange={(e) => setMyName(e.target.value)} />
              </label>
              <label className="field">
                <span>{t("shared-server")}</span>
                <input value={server} spellCheck={false} autoComplete="off" onChange={(e) => setServer(e.target.value)} />
              </label>
              <label className="field">
                <span>{t("shared-token")}</span>
                <input type="password" value={token} autoComplete="off" onChange={(e) => setToken(e.target.value)} />
              </label>
              <p className="hint">{t("shared-create-hint")}</p>
              {vaults.length === 0 && <p className="hint">{t("shared-first-hint")}</p>}
            </>
          ) : (
            <>
              <label className="field">
                <span>{mode === "join" ? t("shared-join-code") : t("shared-device-code")}</span>
                <textarea rows={3} className="mono" value={code} autoFocus spellCheck={false}
                  onChange={(e) => setCode(e.target.value)} />
              </label>
              <p className="hint">{mode === "join" ? t("shared-join-hint") : t("shared-device-hint")}</p>
              {mode === "join" && vaults.length === 0 && <p className="hint">{t("shared-first-hint")}</p>}
            </>
          )}
          {error && <p className="error" role="alert">{error}</p>}
          <div className="actions-end">
            <button type="button" className="secondary" onClick={() => setMode(null)}>{t("editor-cancel")}</button>
            <button type="submit" className="primary"
              disabled={busy || (mode === "create" ? !name.trim() || !myName.trim() || server.length < 10 : !code.trim())}>
              {busy ? t("shared-working") : t(`shared-${mode}-submit`)}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
