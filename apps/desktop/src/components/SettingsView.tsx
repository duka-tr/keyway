// Settings, in tabs: general, security, shared vaults, data (transfer, reset) and about.

import { useEffect, useState, type FormEvent, type KeyboardEvent } from "react";
import { api, errorCode, type ResetPlan, type Settings, type StartupState } from "../api";
import { useApp } from "../context";
import { shortcutFromKey } from "../model";
import { EditorHeader } from "./Editors";
import { Logo } from "./Logo";
import { NewPasswordFields, useNewPassword } from "./NewPassword";
import { SharedSection } from "./SharedSection";

const LANGUAGES = ["en", "tr"] as const;

function HelloSection() {
  const { t, toast, errorText } = useApp();
  const [available, setAvailable] = useState<boolean | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api.helloAvailable().then(setAvailable);
    void api.status().then((s) => setEnabled(s.helloEnabled));
  }, []);

  async function toggle() {
    setBusy(true);
    setError(null);
    try {
      if (enabled) {
        await api.disableHello();
        setEnabled(false);
        toast(t("toast-hello-disabled"));
      } else {
        await api.enableHello();
        setEnabled(true);
        toast(t("toast-hello-enabled"));
      }
    } catch (err) {
      const code = errorCode(err);
      setError(errorText(code));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="settings-section">
      <h2>{t("settings-hello-title")}</h2>
      <p className="hint">{t("settings-hello-hint")}</p>
      {available === false ? (
        <p className="notice">{t("settings-hello-unavailable")}</p>
      ) : (
        <div className="with-button">
          <span className="grow">{enabled ? t("settings-hello-on") : ""}</span>
          <button type="button" className={enabled ? "secondary" : "primary"} disabled={busy || available === null}
            onClick={() => void toggle()}>
            {enabled ? t("settings-hello-disable") : t("settings-hello-enable")}
          </button>
        </div>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

/** Product, version and who makes it (from the built-in brand). */
function AboutSection({ onLicenses }: { onLicenses: () => void }) {
  const { t, info, toast, errorText } = useApp();
  const open = (kind: "website" | "support" | "privacy" | "terms" | "source") =>
    void api.openLink(kind).catch((err) => toast(errorText(errorCode(err))));
  return (
    <section className="settings-section about">
      <h2>{t("settings-about-title")}</h2>
      <div className="brand">
        <Logo size={36} />
        <div>
          <div className="brand-name" translate="no">{info.productName}</div>
          <div className="brand-tagline">{t("settings-version", { version: info.version })}</div>
        </div>
      </div>
      <dl className="about-list">
        <dt>{t("settings-about-developer")}</dt>
        <dd translate="no">{info.vendorName}</dd>
        {info.website && (
          <>
            <dt>{t("settings-about-website")}</dt>
            <dd translate="no">
              <button type="button" className="link" onClick={() => open("website")}>
                {info.website.replace(/^https:\/\//, "")}
              </button>
            </dd>
          </>
        )}
        {info.supportEmail && (
          <>
            <dt>{t("settings-about-support")}</dt>
            <dd translate="no">
              <button type="button" className="link" onClick={() => open("support")}>{info.supportEmail}</button>
            </dd>
          </>
        )}
      </dl>
      <div className="about-links">
        {info.privacyUrl && (
          <button type="button" className="link" onClick={() => open("privacy")}>{t("settings-about-privacy")}</button>
        )}
        {info.termsUrl && (
          <button type="button" className="link" onClick={() => open("terms")}>{t("settings-about-terms")}</button>
        )}
        {info.sourceUrl && (
          <button type="button" className="link" onClick={() => open("source")}>{t("settings-about-source")}</button>
        )}
        <button type="button" className="link" onClick={onLicenses}>{t("settings-about-licenses")}</button>
      </div>
    </section>
  );
}

/** Delete the whole vault after the master password and an explicit confirmation. */
function ResetSection({ onReset }: { onReset: () => void }) {
  const { t, errorText } = useApp();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [understood, setUnderstood] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [plan, setPlan] = useState<ResetPlan[]>([]);
  // The server could not be reached: the next attempt goes on without it.
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    if (!open) return;
    setOffline(false);
    api.sharedResetPlan().then(setPlan).catch(() => setPlan([]));
  }, [open]);

  const blocked = plan.some((p) => p.action === "blocked");

  async function reset(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.resetVault(password, offline);
      setPassword("");
      onReset();
    } catch (err) {
      const code = errorCode(err);
      if (code === "syncOffline") setOffline(true);
      else setError(errorText(code));
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <section className="settings-section">
        <h2>{t("settings-reset-title")}</h2>
        <p className="hint">{t("settings-reset-hint")}</p>
        <div className="actions-end">
          <button type="button" className="danger" onClick={() => setOpen(true)}>{t("settings-reset-open")}</button>
        </div>
      </section>
    );
  }
  return (
    <form className="settings-section" onSubmit={reset}>
      <h2>{t("settings-reset-title")}</h2>
      <p className="warning">{t("settings-reset-warning")}</p>
      {plan.length > 0 && (
        <div className="reset-shared">
          <h3>{t("settings-reset-shared-title")}</h3>
          <ul className="plain-list">
            {plan.map((p) => (
              <li key={p.id} className="with-button">
                <span className="grow">
                  <strong>{p.name}</strong>
                  <span className={p.action === "blocked" ? "error" : "muted"}>{t(`settings-reset-shared-${p.action}`)}</span>
                </span>
                {p.action === "blocked" && (
                  <button type="button" className="secondary" onClick={() => void api.openSharing(p.id)}>
                    {t("shared-manage")}
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {offline && <p className="warning" role="alert">{t("settings-reset-offline")}</p>}
      <label className="field">
        <span>{t("settings-password-current")}</span>
        <input type="password" autoComplete="current-password" value={password} autoFocus
          onChange={(e) => setPassword(e.target.value)} />
      </label>
      <label className="check">
        <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
        <span>{t("settings-reset-confirm")}</span>
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="actions-end">
        <button type="button" className="secondary" onClick={() => setOpen(false)}>{t("editor-cancel")}</button>
        <button type="submit" className="danger" disabled={busy || blocked || !password || !understood}>
          {t(offline ? "settings-reset-force" : "settings-reset-submit")}
        </button>
      </div>
    </form>
  );
}

/** The tabs of the settings, in order. */
export const SETTINGS_TABS = ["general", "security", "sharing", "data", "about"] as const;
export type SettingsTab = (typeof SETTINGS_TABS)[number];

/** A number that is saved when the user leaves the field or presses Enter. */
function NumberField({ label, value, min, max, onSave }: {
  label: string;
  value: number;
  min: number;
  max: number;
  onSave: (value: number) => void;
}) {
  const { t } = useApp();
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  const parsed = Number(text);
  const valid = /^\d+$/.test(text.trim()) && parsed >= min && parsed <= max;

  function commit() {
    if (valid && parsed !== value) onSave(parsed);
  }

  return (
    <label className="field">
      <span>{label}</span>
      <input type="number" min={min} max={max} value={text} aria-invalid={!valid}
        onChange={(e) => setText(e.target.value)} onBlur={commit}
        onKeyDown={(e) => e.key === "Enter" && commit()} />
      {!valid && <span className="error" role="alert">{t("settings-number-range", { min, max })}</span>}
    </label>
  );
}

/** A setting that is on or off, with a line that says what it does. */
function Toggle({ label, hint, checked, disabled, onChange }: {
  label: string;
  hint?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <div className="toggle">
      <label className="check">
        <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
        <span>{label}</span>
      </label>
      {hint && <p className="hint">{hint}</p>}
    </div>
  );
}

/** Start with Windows; shown only where Windows offers it (the installed Store app). */
function StartupToggle() {
  const { t } = useApp();
  const [state, setState] = useState<StartupState>("unavailable");
  useEffect(() => {
    api.startupState().then(setState).catch(() => undefined);
  }, []);
  if (state === "unavailable") return null;
  return (
    <section className="settings-section">
      <Toggle label={t("settings-startup")} checked={state === "on"} disabled={state === "blocked"}
        hint={t(state === "blocked" ? "settings-startup-blocked" : "settings-startup-hint")}
        onChange={(on) => void api.setStartup(on).then(setState).catch(() => undefined)} />
    </section>
  );
}

function HotkeySection({ onChanged }: { onChanged: () => void }) {
  const { t, info, toast, errorText } = useApp();
  const [hotkey, setHotkey] = useState(info.shortcut);
  const [recording, setRecording] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onRecordKey(e: KeyboardEvent<HTMLButtonElement>) {
    if (!recording) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key === "Escape") {
      setRecording(false);
      return;
    }
    const combo = shortcutFromKey(e);
    if (!combo) return; // still holding modifiers only
    setRecording(false);
    setError(null);
    try {
      const saved = await api.setHotkey(combo);
      setHotkey(saved);
      onChanged();
      toast(t("toast-hotkey-saved", { shortcut: saved }));
    } catch (err) {
      setError(errorText(errorCode(err)));
    }
  }

  return (
    <section className="settings-section">
      <div className="field">
        <span>{t("settings-hotkey")}</span>
        <div className="with-button">
          <kbd className="hotkey" translate="no">{recording ? t("settings-hotkey-press") : hotkey}</kbd>
          <button type="button" className="secondary" aria-pressed={recording}
            onClick={() => { setError(null); setRecording((r) => !r); }}
            onKeyDown={(e) => void onRecordKey(e)} onBlur={() => setRecording(false)}>
            {t("settings-hotkey-change")}
          </button>
        </div>
      </div>
      <p className="hint">{t("settings-hotkey-hint")}</p>
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

function PasswordSection({ onChanged }: { onChanged: (recoveryKey: string) => void }) {
  const { t, toast, errorText } = useApp();
  const [current, setCurrent] = useState("");
  const next = useNewPassword("master");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!next.check()) return;
    setBusy(true);
    try {
      const recoveryKey = await api.changePassword(current, next.value);
      setCurrent("");
      next.clear();
      toast(t("toast-password-changed"));
      onChanged(recoveryKey);
    } catch (err) {
      const code = errorCode(err);
      if (code === "weakPassword" || code === "commonPassword") next.fail(errorText(code));
      else setError(errorText(code));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="settings-section" onSubmit={submit}>
      <h2>{t("settings-password-title")}</h2>
      <label className="field">
        <span>{t("settings-password-current")}</span>
        <input type="password" autoComplete="current-password" value={current}
          onChange={(e) => setCurrent(e.target.value)} />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <NewPasswordFields state={next} label={t("settings-password-new")} confirmLabel={t("settings-password-confirm")} />
      <p className="hint">{t("settings-password-hint")}</p>
      <div className="actions-end">
        <button type="submit" className="secondary" disabled={busy || !current || !next.value}>
          {t("settings-password-submit")}
        </button>
      </div>
    </form>
  );
}

export function SettingsView({ initialTab = "general", onClose, onInfoChanged, onExportAll, onImport, onReset, onPasswordChanged, onLicenses }: {
  initialTab?: SettingsTab;
  onClose: () => void;
  /** Something the app info or status carries (language, shortcut, timeouts) changed. */
  onInfoChanged: () => void;
  onExportAll: () => void;
  onImport: () => void;
  /** The vault was deleted: back to first-run setup. */
  onReset: () => void;
  /** The master password was changed (the vault re-keyed): show the new recovery key. */
  onPasswordChanged: (recoveryKey: string) => void;
  /** Show the third-party license notices. */
  onLicenses: () => void;
}) {
  const { t, info, errorText } = useApp();
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getSettings().then(setSettings).catch((err) => setError(errorText(errorCode(err))));
    // Read once; changes made here are kept in the state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Every setting applies at once: there is no "Save" to forget.
  async function change(patch: Partial<Settings>) {
    if (!settings) return;
    const before = settings;
    const next = { ...settings, ...patch };
    setSettings(next);
    setError(null);
    try {
      await api.saveSettings(next);
      onInfoChanged();
    } catch (err) {
      setSettings(before);
      setError(errorText(errorCode(err)));
    }
  }

  return (
    <div className="editor" onKeyDown={(e) => e.key === "Escape" && onClose()}>
      <EditorHeader title={t("settings-title")} onCancel={onClose} />
      <nav className="vault-tabs settings-tabs" role="tablist" aria-label={t("settings-title")}>
        {SETTINGS_TABS.map((x) => (
          <button key={x} type="button" role="tab" aria-selected={tab === x} className={tab === x ? "tab active" : "tab"}
            onClick={() => setTab(x)}>{t(`settings-tab-${x}`)}</button>
        ))}
      </nav>
      <div className="editor-body" role="tabpanel" key={tab}>
        {error && <p className="error" role="alert">{error}</p>}

        {tab === "general" && settings && (
          <>
            <section className="settings-section">
              <label className="field">
                <span>{t("settings-language")}</span>
                <select value={settings.language ?? ""} onChange={(e) => void change({ language: e.target.value || null })}>
                  <option value="">{t("settings-language-system")}</option>
                  {LANGUAGES.map((l) => (
                    <option key={l} value={l}>{t(`language-${l}`)}</option>
                  ))}
                </select>
              </label>
              <p className="hint">{t("settings-tray-hint")}</p>
            </section>
            <StartupToggle />
            <HotkeySection onChanged={onInfoChanged} />
          </>
        )}

        {tab === "security" && settings && (
          <>
            <section className="settings-section">
              <h2>{t("settings-lock-title")}</h2>
              <NumberField label={t("settings-auto-lock")} min={1} max={240} value={settings.autoLockMinutes}
                onSave={(v) => void change({ autoLockMinutes: v })} />
              <Toggle label={t("settings-system-activity")} checked={settings.countSystemActivity}
                hint={t(settings.countSystemActivity ? "settings-system-activity-on" : "settings-system-activity-off")}
                onChange={(v) => void change({ countSystemActivity: v })} />
              <Toggle label={t("settings-lock-with-windows")} checked={settings.lockWithWindows}
                hint={t("settings-lock-with-windows-hint")} onChange={(v) => void change({ lockWithWindows: v })} />
              <NumberField label={t("settings-clipboard")} min={5} max={600} value={settings.clipboardClearSeconds}
                onSave={(v) => void change({ clipboardClearSeconds: v })} />
            </section>
            <HelloSection />
            <section className="settings-section">
              <h2>{t("settings-capture-title")}</h2>
              <Toggle label={t("settings-capture")} checked={info.captureAllowed} hint={t("settings-capture-hint")}
                onChange={(v) => void api.setCaptureAllowed(v).then(onInfoChanged).catch(() => undefined)} />
            </section>
            <PasswordSection onChanged={onPasswordChanged} />
          </>
        )}

        {tab === "sharing" && <SharedSection />}

        {tab === "data" && (
          <>
            <section className="settings-section">
              <h2>{t("settings-transfer-title")}</h2>
              <div className="with-button">
                <button type="button" className="secondary" onClick={onExportAll}>{t("settings-export-all")}</button>
                <button type="button" className="secondary" onClick={onImport}>{t("settings-import")}</button>
              </div>
            </section>
            <ResetSection onReset={onReset} />
          </>
        )}

        {tab === "about" && <AboutSection onLicenses={onLicenses} />}
      </div>
    </div>
  );
}
