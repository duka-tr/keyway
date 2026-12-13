// The app's own confirmation dialog. `window.confirm` must never be used: the dialog
// plugin replaces it with an asynchronous version whose result (a promise) is always
// "true" in an `if`, so deletions went ahead without waiting for an answer.

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

export interface Question {
  /** Short heading: what is about to happen. */
  title: string;
  /** What exactly is affected, and whether it can be undone. */
  message: string;
  /** Label of the button that goes ahead (a verb, e.g. "Delete"). */
  confirm: string;
}

/** Ask the user; resolves to `true` only after a click on the confirming button. */
export type Ask = (question: Question) => Promise<boolean>;

interface Pending {
  question: Question;
  answer: (yes: boolean) => void;
}

/** The `ask` function and the dialog to render next to the app's content. */
export function useConfirmDialog(cancelLabel: string): { ask: Ask; dialog: ReactNode; dismiss: () => void } {
  const [pending, setPending] = useState<Pending | null>(null);
  const open = useRef<Pending | null>(null);

  const settle = useCallback((yes: boolean) => {
    open.current?.answer(yes);
    open.current = null;
    setPending(null);
  }, []);

  const ask = useCallback<Ask>((question) => {
    // A second question replaces the first, which counts as "no".
    open.current?.answer(false);
    return new Promise<boolean>((answer) => {
      open.current = { question, answer };
      setPending(open.current);
    });
  }, []);

  const dismiss = useCallback(() => settle(false), [settle]);

  return {
    ask,
    dismiss,
    dialog: pending && <ConfirmDialog question={pending.question} cancelLabel={cancelLabel} onAnswer={settle} />,
  };
}

function ConfirmDialog({ question, cancelLabel, onAnswer }: {
  question: Question;
  cancelLabel: string;
  onAnswer: (yes: boolean) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const before = document.activeElement;
    // Enter must not delete anything by accident: "Cancel" has the focus.
    cancel.current?.focus();
    // First in line (capture), so Esc does not also close the screen or panel behind.
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopImmediatePropagation();
        onAnswer(false);
      } else if (e.key === "Tab") {
        const buttons = [...(box.current?.querySelectorAll("button") ?? [])];
        const at = buttons.indexOf(document.activeElement as HTMLButtonElement);
        e.preventDefault();
        buttons[(at + (e.shiftKey ? buttons.length - 1 : 1)) % buttons.length]?.focus();
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("keydown", onKey, true);
      if (before instanceof HTMLElement && before.isConnected) before.focus();
    };
  }, [onAnswer]);

  return (
    <div className="dialog-backdrop">
      <div ref={box} className="dialog" role="alertdialog" aria-modal="true" aria-labelledby="dialog-title"
        aria-describedby="dialog-message">
        <h1 id="dialog-title">{question.title}</h1>
        <p id="dialog-message">{question.message}</p>
        <div className="dialog-actions">
          <button ref={cancel} type="button" className="secondary" onClick={() => onAnswer(false)}>{cancelLabel}</button>
          <button type="button" className="danger" onClick={() => onAnswer(true)}>{question.confirm}</button>
        </div>
      </div>
    </div>
  );
}
