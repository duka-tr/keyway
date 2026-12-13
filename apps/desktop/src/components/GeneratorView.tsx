// Password, PIN and key generator (decided 2026-12-12). Two places: a screen of its own
// in the panel ("Generate password" in the footer, Ctrl+G), and a small box under the
// entry editor's password field. Values come from the core (OS random source), are never
// stored, and are copied through the core's clipboard (history-excluded, auto-cleared).

import { useEffect, useRef, useState } from "react";
import { api, errorCode, type Generated, type GeneratorOptions } from "../api";
import { useApp } from "../context";
import { kebab } from "../model";
import { EditorHeader } from "./Editors";
import { Icon } from "./Icon";

const KINDS = ["password", "pin", "key"] as const;
const KEY_BYTES = [16, 32, 64] as const;
const KEY_FORMATS = ["hex", "base64", "base64Url"] as const;

/** A word for the strength: below 50 bits weak, 80 fair, 110 strong, then very strong. */
export function strengthOf(bits: number): "weak" | "fair" | "strong" | "very-strong" {
  if (bits < 50) return "weak";
  if (bits < 80) return "fair";
  if (bits < 110) return "strong";
  return "very-strong";
}

/** Whether the password options still leave a character to choose from (the core checks too). */
export function hasCharacters(o: GeneratorOptions): boolean {
  return o.kind !== "password" || o.upper || o.lower || o.digits || o.symbols;
}

function useGenerator() {
  const { errorText } = useApp();
  const [options, setOptions] = useState<GeneratorOptions | null>(null);
  const [generated, setGenerated] = useState<Generated | null>(null);
  const [error, setError] = useState<string | null>(null);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => {
    api.getSettings().then((s) => setOptions(s.generator)).catch(() => setError(errorText("internal")));
  }, [errorText]);

  async function run(o: GeneratorOptions) {
    if (!hasCharacters(o)) {
      setGenerated(null);
      setError(errorText("invalidGenerator"));
      return;
    }
    try {
      setGenerated(await api.generateSecret(o));
      setError(null);
    } catch (err) {
      setGenerated(null);
      setError(errorText(errorCode(err)));
    }
  }

  // A new value for every change; dragging the length slider waits for a pause.
  useEffect(() => {
    if (!options) return;
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => void run(options), 120);
    return () => window.clearTimeout(timer.current);
  }, [options]);

  const change = (patch: Partial<GeneratorOptions>) => setOptions((o) => (o ? { ...o, ...patch } : o));
  return { options, generated, error, change, again: () => options && void run(options) };
}

function Controls({ options, change }: { options: GeneratorOptions; change: (p: Partial<GeneratorOptions>) => void }) {
  const { t } = useApp();
  return (
    <>
      <nav className="vault-tabs generator-kinds" role="tablist" aria-label={t("generator-kind")}>
        {KINDS.map((k) => (
          <button key={k} type="button" role="tab" aria-selected={options.kind === k}
            className={options.kind === k ? "tab active" : "tab"} onClick={() => change({ kind: k })}>
            {t(`generator-kind-${k}`)}
          </button>
        ))}
      </nav>
      {options.kind === "password" && (
        <>
          <label className="field">
            <span>{t("generator-length", { count: options.length })}</span>
            <input type="range" min={8} max={64} value={Math.min(options.length, 64)}
              onChange={(e) => change({ length: Number(e.target.value) })} />
          </label>
          <div className="generator-checks">
            {(["upper", "lower", "digits", "symbols"] as const).map((k) => (
              <label key={k} className="check small">
                <input type="checkbox" checked={options[k]} onChange={(e) => change({ [k]: e.target.checked })} />
                <span>{t(`generator-${k}`)}</span>
              </label>
            ))}
          </div>
          <label className="check small">
            <input type="checkbox" checked={options.avoidAmbiguous}
              onChange={(e) => change({ avoidAmbiguous: e.target.checked })} />
            <span>{t("generator-avoid-ambiguous")}</span>
          </label>
          <label className="field">
            <span>{t("generator-exclude")}</span>
            <input value={options.exclude} maxLength={64} spellCheck={false} autoComplete="off" className="mono"
              onChange={(e) => change({ exclude: e.target.value })} />
          </label>
        </>
      )}
      {options.kind === "pin" && (
        <label className="field">
          <span>{t("generator-length", { count: options.pinLength })}</span>
          <input type="range" min={4} max={12} value={options.pinLength}
            onChange={(e) => change({ pinLength: Number(e.target.value) })} />
        </label>
      )}
      {options.kind === "key" && (
        <div className="row">
          <label className="field">
            <span>{t("generator-key-size")}</span>
            <select value={options.keyBytes}
              onChange={(e) => change({ keyBytes: Number(e.target.value) as GeneratorOptions["keyBytes"] })}>
              {KEY_BYTES.map((b) => <option key={b} value={b}>{t("generator-bytes", { count: b, bits: b * 8 })}</option>)}
            </select>
          </label>
          <label className="field">
            <span>{t("generator-key-format")}</span>
            <select value={options.keyFormat}
              onChange={(e) => change({ keyFormat: e.target.value as GeneratorOptions["keyFormat"] })}>
              {KEY_FORMATS.map((f) => <option key={f} value={f}>{t(`generator-format-${kebab(f)}`)}</option>)}
            </select>
          </label>
        </div>
      )}
    </>
  );
}

function Result({ generated, error, again }: { generated: Generated | null; error: string | null; again: () => void }) {
  const { t } = useApp();
  return (
    <div className="generator-result" aria-live="polite">
      <div className="with-button">
        <code className="generator-value" translate="no">{generated?.value ?? ""}</code>
        <button type="button" className="icon" title={t("generator-again")} aria-label={t("generator-again")}
          disabled={!generated} onClick={again}>
          <Icon name="refresh" />
        </button>
      </div>
      {error ? (
        <p className="error" role="alert">{error}</p>
      ) : generated && (
        <p className={`hint strength strength-${strengthOf(generated.bits)}`}>
          {t("generator-strength", { bits: generated.bits, word: t(`generator-${strengthOf(generated.bits)}`) })}
        </p>
      )}
    </div>
  );
}

/** The generator as a panel screen. */
export function GeneratorView({ onClose, onNewEntry }: {
  onClose: () => void;
  /** Open a new entry with the value as its password. */
  onNewEntry: (password: string) => void;
}) {
  const { t, toast, errorText, status } = useApp();
  const { options, generated, error, change, again } = useGenerator();
  return (
    <div className="editor" onKeyDown={(e) => e.key === "Escape" && onClose()}>
      <EditorHeader title={t("generator-title")} onCancel={onClose} />
      <div className="editor-body">
        <p className="hint">{t("generator-hint")}</p>
        {options && <Controls options={options} change={change} />}
        <Result generated={generated} error={error} again={again} />
      </div>
      <div className="editor-actions">
        <button type="button" className="primary" disabled={!generated} onClick={() => {
          api.copyGenerated()
            .then(() => toast(t("toast-copied", { seconds: status.clipboardClearSeconds })))
            .catch((err) => toast(errorText(errorCode(err))));
        }}>
          <Icon name="copy" size={14} /> {t("generator-copy")}
        </button>
        <button type="button" className="secondary" disabled={!generated}
          onClick={() => generated && onNewEntry(generated.value)}>
          {t("generator-new-entry")}
        </button>
      </div>
    </div>
  );
}

/** The generator as a box under a password field. */
export function GeneratorBox({ onUse, onClose }: { onUse: (value: string) => void; onClose: () => void }) {
  const { t } = useApp();
  const { options, generated, error, change, again } = useGenerator();
  return (
    <div className="generator-box">
      {options && <Controls options={options} change={change} />}
      <Result generated={generated} error={error} again={again} />
      <div className="actions-end">
        <button type="button" className="secondary" onClick={onClose}>{t("editor-cancel")}</button>
        <button type="button" className="primary" disabled={!generated} onClick={() => generated && onUse(generated.value)}>
          {t("generator-use")}
        </button>
      </div>
    </div>
  );
}
