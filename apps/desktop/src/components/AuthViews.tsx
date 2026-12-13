// Vault setup, unlock, recovery and the one-time recovery-key screen.

import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, errorCode } from "../api";
import { useApp } from "../context";
import { Icon } from "./Icon";
import { Logo } from "./Logo";
import { NewPasswordFields, useNewPassword } from "./NewPassword";

function useAutofocus<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  useEffect(() => ref.current?.focus(), []);
  return ref;
}

function Brand() {
  const { info } = useApp();
  return (
    <div className="brand" data-tauri-drag-region>
      <Logo size={44} />
      <div>
        <div className="brand-name">{info.productName}</div>
        <div className="brand-tagline">{info.tagline}</div>
      </div>
    </div>
  );
}

export function SetupView({ onCreated }: { onCreated: (recoveryKey: string) => void }) {
  const { t, errorText } = useApp();
  const password = useNewPassword("master");
  const [busy, setBusy] = useState(false);
  const first = useAutofocus<HTMLInputElement>();

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!password.check()) return;
    setBusy(true);
    try {
      const key = await api.createVault(password.value);
      password.clear();
      onCreated(key);
    } catch (err) {
      password.fail(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="auth" onSubmit={submit}>
      <Brand />
      <h1>{t("setup-title")}</h1>
      <p className="muted">{t("setup-intro")}</p>
      <NewPasswordFields state={password} inputRef={first} label={t("setup-password")} confirmLabel={t("setup-confirm")} />
      <button className="primary" type="submit" disabled={busy || !password.value}>
        {busy ? t("setup-working") : t("setup-create")}
      </button>
    </form>
  );
}

export function RecoveryKeyView({ recoveryKey, onDone, replaced = false }: {
  recoveryKey: string;
  onDone: () => void;
  /** Issued by a password change: the previous recovery key no longer works. */
  replaced?: boolean;
}) {
  const { t, toast, status, errorText } = useApp();
  const [confirmed, setConfirmed] = useState(false);
  const groups = recoveryKey.split("-");

  // Never in a recording or a shared screen, even when the user allowed that.
  useEffect(() => {
    void api.protectScreen(true).catch(() => undefined);
    return () => void api.protectScreen(false).catch(() => undefined);
  }, []);

  function copy() {
    api.copyCode(recoveryKey)
      .then(() => toast(t("toast-copied", { seconds: status.clipboardClearSeconds })))
      .catch((err) => toast(errorText(errorCode(err))));
  }

  return (
    <div className="auth">
      <Brand />
      <h1>{t("recovery-title")}</h1>
      <p className="muted">{t("recovery-intro")}</p>
      {replaced && <p className="notice" role="note">{t("recovery-replaced")}</p>}
      <div className="recovery-key" translate="no">
        {groups.map((g, i) => (
          <span key={i}>{g}</span>
        ))}
      </div>
      <div className="button-row">
        <button type="button" className="secondary" onClick={copy}>
          <Icon name="copy" size={14} /> {t("recovery-copy")}
        </button>
        <button type="button" className="secondary" onClick={() => window.print()}>
          {t("recovery-print")}
        </button>
      </div>
      <label className="check">
        <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
        <span>{t("recovery-confirm")}</span>
      </label>
      <button className="primary" type="button" disabled={!confirmed} onClick={onDone}>
        {t("recovery-continue")}
      </button>
    </div>
  );
}

export function UnlockView({ onUnlocked, onForgot, notice, quiet }: {
  onUnlocked: () => void;
  onForgot: () => void;
  notice: string | null;
  /** Opened by a manual lock: wait for the next opening before asking for Hello. */
  quiet: boolean;
}) {
  const { t, errorText, status } = useApp();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [helloBusy, setHelloBusy] = useState(false);
  const input = useAutofocus<HTMLInputElement>();
  const triedHello = useRef(false);

  async function hello() {
    setHelloBusy(true);
    setError(null);
    try {
      await api.unlockWithHello();
      onUnlocked();
    } catch (err) {
      // Always say what happened: a prompt that never appeared otherwise looks like nothing.
      setError(errorText(errorCode(err)));
      input.current?.focus();
    } finally {
      setHelloBusy(false);
    }
  }

  // Ask for Windows Hello only when the user opens the panel (never from an auto-lock
  // while the panel is hidden): once if it is already focused, then on every opening.
  useEffect(() => {
    if (!status.helloEnabled) return;
    if (!triedHello.current && !quiet && document.hasFocus()) {
      triedHello.current = true;
      void hello();
    }
    // Only when the user opened the panel (hotkey, tray), not on a second program start.
    const onShown = (e: Event) => {
      if ((e as CustomEvent<{ byUser?: boolean } | null>).detail?.byUser !== false) void hello();
    };
    window.addEventListener("kw-focus", onShown);
    return () => window.removeEventListener("kw-focus", onShown);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.helloEnabled]);

  useEffect(() => {
    const focus = () => input.current?.focus();
    window.addEventListener("kw-focus", focus);
    return () => window.removeEventListener("kw-focus", focus);
  }, [input]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.unlock(password);
      setPassword("");
      onUnlocked();
    } catch (err) {
      setError(errorText(errorCode(err)));
      input.current?.select();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="auth" onSubmit={submit}>
      <Brand />
      <h1>{t("unlock-title")}</h1>
      {notice && <p className="notice" role="status">{notice}</p>}
      {status.helloEnabled && (
        <button type="button" className="secondary hello" disabled={helloBusy} onClick={() => void hello()}>
          <Icon name="fingerprint" />
          {helloBusy ? t("unlock-hello-working") : t("unlock-hello")}
        </button>
      )}
      <label className="field">
        <span>{t("unlock-password")}</span>
        <input ref={input} type="password" autoComplete="current-password" value={password}
          onChange={(e) => setPassword(e.target.value)} />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <button className="primary" type="submit" disabled={busy || !password}>
        {busy ? t("unlock-working") : t("unlock-submit")}
      </button>
      <button type="button" className="link" onClick={onForgot}>
        {t("unlock-forgot")}
      </button>
    </form>
  );
}

export function RecoverView({ onRecovered, onBack }: {
  onRecovered: (newRecoveryKey: string) => void;
  onBack: () => void;
}) {
  const { t, errorText } = useApp();
  const [key, setKey] = useState("");
  const password = useNewPassword("master");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const first = useAutofocus<HTMLInputElement>();

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!password.check()) return;
    setBusy(true);
    try {
      const fresh = await api.recover(key, password.value);
      setKey("");
      password.clear();
      onRecovered(fresh);
    } catch (err) {
      const code = errorCode(err);
      if (code === "weakPassword" || code === "commonPassword") password.fail(errorText(code));
      else setError(errorText(code));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="auth" onSubmit={submit}>
      <Brand />
      <h1>{t("recover-title")}</h1>
      <label className="field">
        <span>{t("recover-key")}</span>
        <input ref={first} className="mono" spellCheck={false} autoComplete="off" value={key}
          onChange={(e) => setKey(e.target.value)} />
      </label>
      <NewPasswordFields state={password} label={t("recover-new-password")} confirmLabel={t("settings-password-confirm")} />
      {error && <p className="error" role="alert">{error}</p>}
      <button className="primary" type="submit" disabled={busy || !key || !password.value}>
        {t("recover-submit")}
      </button>
      <button type="button" className="link" onClick={onBack}>
        {t("recover-back")}
      </button>
    </form>
  );
}
