// Panel root: loads brand and locale, routes between setup / unlock / main views.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, type AppInfo, type Status } from "./api";
import { AppContext, type Ctx } from "./context";
import { createTranslator } from "./i18n";
import { LOCK_NOTICES, activityReporter, errorMessageId } from "./model";
import { RecoverView, RecoveryKeyView, SetupView, UnlockView } from "./components/AuthViews";
import { useConfirmDialog } from "./components/ConfirmDialog";
import { Logo } from "./components/Logo";
import { MainView } from "./components/MainView";
import { SharingWindow } from "./components/SharingWindow";

type View =
  | { name: "loading" }
  | { name: "setup" }
  | { name: "recovery-key"; key: string; replaced?: boolean }
  | { name: "unlock"; notice: string | null; quiet?: boolean }
  | { name: "recover" }
  | { name: "main" };

function applyBrand(info: AppInfo) {
  const root = document.documentElement;
  root.style.setProperty("--brand", info.primaryColor);
  root.style.setProperty("--accent", info.accentColor);
  root.lang = info.locale;
  document.title = info.productName;
}

export function App() {
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [view, setView] = useState<View>({ name: "loading" });
  const [toastText, setToastText] = useState<string | null>(null);
  // The sharing window shows another vault by changing its hash (audit D-11).
  const [hash, setHash] = useState(window.location.hash);
  const toastTimer = useRef<number | undefined>(undefined);

  const t = useMemo(
    () =>
      info
        ? createTranslator(info.locale, {
            productName: info.productName,
            tagline: info.tagline,
            vendorName: info.vendorName,
          })
        : () => "",
    [info],
  );

  const toast = useCallback((message: string) => {
    setToastText(message);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastText(null), 2600);
  }, []);

  const errorText = useCallback(
    (code: string) => t(errorMessageId(code), { min: info?.minPasswordChars ?? 0, minShare: info?.minSharePasswordChars ?? 0 }),
    [t, info],
  );

  const { ask, dialog, dismiss } = useConfirmDialog(t("editor-cancel"));

  // Brand, locale and shortcut change with the settings: read them again, and the
  // status, which carries the timeouts shown in messages (audit D-12).
  const reloadInfo = useCallback(() => {
    void api.appInfo().then((i) => {
      applyBrand(i);
      setInfo(i);
    });
    void api.status().then(setStatus).catch(() => undefined);
  }, []);

  // Key presses and clicks are user activity: they keep the vault unlocked while in use.
  // Background reloads never count (audit D-1).
  useEffect(() => {
    const report = activityReporter(() => void api.noteActivity().catch(() => undefined));
    window.addEventListener("pointerdown", report, true);
    window.addEventListener("keydown", report, true);
    const onHash = () => setHash(window.location.hash);
    window.addEventListener("hashchange", onHash);
    return () => {
      window.removeEventListener("pointerdown", report, true);
      window.removeEventListener("keydown", report, true);
      window.removeEventListener("hashchange", onHash);
    };
  }, []);

  // `quiet`: the user just locked the vault, so do not ask for Windows Hello right away.
  const refresh = useCallback(async (notice: string | null = null, quiet = false) => {
    const s = await api.status();
    setStatus(s);
    if (!s.vaultExists) setView({ name: "setup" });
    else if (!s.unlocked) setView({ name: "unlock", notice, quiet });
    else setView({ name: "main" });
  }, []);

  useEffect(() => {
    void api.appInfo().then((i) => {
      applyBrand(i);
      setInfo(i);
      return refresh();
    });
  }, [refresh]);

  useEffect(() => {
    const offLocked = listen<string>("kw://locked", (event) => {
      // A question about something in the vault is void once the vault is locked.
      dismiss();
      const notice = LOCK_NOTICES[event.payload];
      // A new recovery key on screen is shown only once: locking must not take it away
      // before the user confirmed it was saved; "Continue" leads to sign-in (R2-5).
      if (info && view.name !== "recovery-key") void refresh(notice ? t(notice) : null);
    });
    // `byUser` is false for a second start of the program, which any process can cause:
    // the sign-in screen then does not ask for Windows Hello (audit D-17).
    const offShown = listen<{ byUser?: boolean } | null>("kw://shown", (event) =>
      window.dispatchEvent(new CustomEvent("kw-focus", { detail: { byUser: event.payload?.byUser !== false } })));
    const offShared = listen<string[]>("kw://shared", (event) =>
      window.dispatchEvent(new CustomEvent("kw-shared", { detail: event.payload })));
    const onKey = (e: KeyboardEvent) => {
      // Esc on auth screens hides the panel; the main view handles Esc itself.
      if (e.key === "Escape" && view.name !== "main" && !hash.startsWith("#sharing/")) void api.hidePanel();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      void offLocked.then((off) => off());
      void offShown.then((off) => off());
      void offShared.then((off) => off());
      window.removeEventListener("keydown", onKey);
    };
  }, [info, refresh, t, view.name, hash, dismiss]);

  // Sign-in screens use the small fixed panel (not in the sharing window). The recovery
  // key needs the room of the full, resizable one.
  const sharingWindow = hash.startsWith("#sharing/");
  useEffect(() => {
    if (view.name !== "loading" && !sharingWindow) void api.setCompact(view.name !== "main" && view.name !== "recovery-key").catch(() => undefined);
  }, [view.name, sharingWindow]);

  if (!info || !status || view.name === "loading") {
    return <div className="loading" aria-busy="true" />;
  }

  const ctx: Ctx = { t, info, status, toast, errorText, ask };
  // The sharing window (a separate, normal window) renders only the sharing settings.
  const sharing = /^#sharing\/([0-9a-f]{32})$/.exec(hash);
  if (sharing?.[1]) {
    return (
      <AppContext.Provider value={ctx}>
        <SharingWindow key={sharing[1]} vault={sharing[1]} />
        <div className={toastText ? "toast visible" : "toast"} role="status" aria-live="polite">
          {toastText}
        </div>
        {dialog}
      </AppContext.Provider>
    );
  }
  return (
    <AppContext.Provider value={ctx}>
      <div className="panel">
        {view.name === "setup" && <SetupView onCreated={(key) => setView({ name: "recovery-key", key })} />}
        {view.name === "recovery-key" && (
          <RecoveryKeyView recoveryKey={view.key} replaced={view.replaced ?? false} onDone={() => void refresh()} />
        )}
        {view.name === "unlock" && (
          <UnlockView notice={view.notice} quiet={view.quiet ?? false} onUnlocked={() => void refresh()}
            onForgot={() => setView({ name: "recover" })} />
        )}
        {view.name === "recover" && (
          <RecoverView onRecovered={(key) => setView({ name: "recovery-key", key })}
            onBack={() => setView({ name: "unlock", notice: null })} />
        )}
        {view.name === "main" && (
          <div className="app-bar" data-tauri-drag-region>
            <Logo size={14} />
            <span className="grow">{info.productName}</span>
            {info.captureAllowed && <span className="badge warn">{t("panel-capture-allowed")}</span>}
          </div>
        )}
        {view.name === "main" && (
          <MainView onLock={() => void refresh(null, true)} onInfoChanged={reloadInfo}
            onRecoveryKey={(key) => {
              void api.status().then(setStatus).catch(() => undefined);
              setView({ name: "recovery-key", key, replaced: true });
            }} />
        )}
        <div className={toastText ? "toast visible" : "toast"} role="status" aria-live="polite">
          {toastText}
        </div>
        {dialog}
      </div>
    </AppContext.Provider>
  );
}
