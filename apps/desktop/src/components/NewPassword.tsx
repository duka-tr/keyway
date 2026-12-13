// Choosing a new password (master or share package): two fields, the rules, and one
// message that always fits what is in the fields now.

import { useState, type Ref } from "react";
import { useApp } from "../context";
import { newPasswordProblem } from "../model";

export interface NewPassword {
  value: string;
  /** Validate before sending; shows the problem and returns `false` if there is one. */
  check: () => boolean;
  /** Show a refusal of the core until the fields change. */
  fail: (message: string) => void;
  clear: () => void;
  /** Both fields have text. */
  filled: boolean;
  fields: FieldsState;
}

interface FieldsState {
  password: string;
  confirm: string;
  min: number;
  message: string | null;
  setPassword: (value: string) => void;
  setConfirm: (value: string) => void;
}

/** `share`: the password of a share package, with its own minimum length. */
export function useNewPassword(kind: "master" | "share"): NewPassword {
  const { t, info } = useApp();
  const min = kind === "master" ? info.minPasswordChars : info.minSharePasswordChars;
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  // Nothing is wrong while the user is still typing for the first time.
  const [checked, setChecked] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);

  const problem = newPasswordProblem(password, confirm, min);
  const problemText = problem === "tooShort" ? t("password-too-short", { min, count: [...password].length })
    : problem === "mismatch" ? t("setup-mismatch") : null;

  return {
    value: password,
    filled: !!password && !!confirm,
    check: () => {
      setChecked(true);
      setRefused(null);
      return problem === null;
    },
    fail: setRefused,
    clear: () => {
      setPassword("");
      setConfirm("");
      setChecked(false);
      setRefused(null);
    },
    fields: {
      password,
      confirm,
      min,
      message: refused ?? (checked ? problemText : null),
      setPassword: (v) => {
        setPassword(v);
        setRefused(null);
      },
      setConfirm: (v) => {
        setConfirm(v);
        setRefused(null);
      },
    },
  };
}

export function NewPasswordFields({ state, label, confirmLabel, inputRef, autoFocus = false }: {
  state: NewPassword;
  label: string;
  confirmLabel: string;
  inputRef?: Ref<HTMLInputElement>;
  autoFocus?: boolean;
}) {
  const { t } = useApp();
  const f = state.fields;
  return (
    <>
      <label className="field">
        <span>{label}</span>
        <input ref={inputRef} type="password" autoComplete="new-password" value={f.password} autoFocus={autoFocus}
          onChange={(e) => f.setPassword(e.target.value)} />
      </label>
      <label className="field">
        <span>{confirmLabel}</span>
        <input type="password" autoComplete="new-password" value={f.confirm}
          onChange={(e) => f.setConfirm(e.target.value)} />
      </label>
      <p className="hint">{t("setup-hint", { min: f.min })}</p>
      {f.message && <p className="error" role="alert">{f.message}</p>}
    </>
  );
}
