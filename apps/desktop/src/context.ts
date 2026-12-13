import { createContext, useContext } from "react";
import type { AppInfo, Status } from "./api";
import type { Ask } from "./components/ConfirmDialog";
import type { Translate } from "./i18n";

export interface Ctx {
  t: Translate;
  info: AppInfo;
  status: Status;
  /** Show a short message at the bottom of the panel. */
  toast: (message: string) => void;
  /** Localized message for an IPC error code. */
  errorText: (code: string) => string;
  /** Ask before something that cannot be undone. */
  ask: Ask;
}

export const AppContext = createContext<Ctx | null>(null);

export function useApp(): Ctx {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error("AppContext missing"); // i18n-ok: developer error
  return ctx;
}
