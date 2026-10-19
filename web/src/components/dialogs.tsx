import * as Dialog from "@radix-ui/react-dialog";
import { FocusScope } from "@radix-ui/react-focus-scope";
import { AlertTriangle, HelpCircle } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button, TextArea } from "./ui";

export interface AskOptions {
  title: string;
  description?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  /** Styles the confirm button as destructive. */
  danger?: boolean;
  /** Shows a text box and returns what was typed. */
  input?: { label: string; placeholder?: string; maxLength?: number };
}
export interface AskResult {
  ok: boolean;
  value: string;
}

interface Dialogs {
  ask: (o: AskOptions) => Promise<AskResult>;
  confirm: (o: Omit<AskOptions, "input">) => Promise<boolean>;
}

// Without a provider (unit tests of single pages) fall back to the browser's own dialogs.
const fallback: Dialogs = {
  ask: async (o) => {
    const v = o.input ? window.prompt(o.title) : "";
    return { ok: v !== null, value: v ?? "" };
  },
  confirm: async (o) => window.confirm(o.title),
};
const Ctx = createContext<Dialogs>(fallback);

/** Promise-based confirm and prompt dialogs built on Radix Dialog (focus trap, Escape, labelled, returns focus). */
export const useDialogs = () => useContext(Ctx);

/**
 * Radix's modal Dialog injects a <style> element (react-remove-scroll) that the production CSP (style-src 'self')
 * forbids. So the dialog is rendered non-modal and the modal behaviour is rebuilt from parts that need no inline
 * style: our own overlay (a click outside closes), a focus trap and loop (Radix FocusScope), Escape to close,
 * aria-modal, and a body class for scroll locking.
 */
function useScrollLock(active: boolean) {
  useEffect(() => {
    if (!active) return;
    document.body.classList.add("scroll-locked");
    return () => document.body.classList.remove("scroll-locked");
  }, [active]);
}

export function DialogProvider({ children }: { children: ReactNode }) {
  const [req, setReq] = useState<{ opts: AskOptions; resolve: (r: AskResult) => void } | null>(null);
  const [text, setText] = useState("");
  const settled = useRef(false);
  useScrollLock(req !== null);

  const ask = useCallback(
    (opts: AskOptions) =>
      new Promise<AskResult>((resolve) => {
        settled.current = false;
        setText("");
        setReq({ opts, resolve });
      }),
    [],
  );
  const value = useMemo<Dialogs>(() => ({ ask, confirm: async (o) => (await ask(o)).ok }), [ask]);

  function close(ok: boolean) {
    if (!req || settled.current) return;
    settled.current = true;
    req.resolve({ ok, value: ok ? text.trim() : "" });
    setReq(null);
  }

  const o = req?.opts;
  return (
    <Ctx.Provider value={value}>
      {children}
      <Dialog.Root open={req !== null} modal={false} onOpenChange={(open) => !open && close(false)}>
        <Dialog.Portal>
          <div className="dialog-overlay fixed inset-0 z-50 bg-slate-950/55 backdrop-blur-sm" data-state={req ? "open" : "closed"} aria-hidden="true" />
          <Dialog.Content aria-modal="true" className="dialog-content glass fixed left-1/2 top-1/2 z-50 w-[min(92vw,28rem)] -translate-x-1/2 -translate-y-1/2 rounded-2xl p-6 shadow-2xl outline-none">
            <FocusScope trapped loop>
            <div className="flex gap-3">
              <span className={`grid size-10 shrink-0 place-items-center rounded-xl ${o?.danger ? "bg-red-500/15 text-red-600 dark:text-red-300" : "bg-brand-500/15 text-brand-600 dark:text-brand-300"}`}>
                {o?.danger ? <AlertTriangle className="size-5" aria-hidden="true" /> : <HelpCircle className="size-5" aria-hidden="true" />}
              </span>
              <div className="min-w-0 flex-1">
                <Dialog.Title className="text-base font-semibold tracking-tight">{o?.title}</Dialog.Title>
                <Dialog.Description className="mt-1 text-sm text-slate-600 dark:text-slate-400">{o?.description ?? "Please confirm."}</Dialog.Description>
              </div>
            </div>
            {o?.input && (
              <form
                className="mt-4"
                onSubmit={(e) => {
                  e.preventDefault();
                  close(true);
                }}
              >
                <TextArea label={o.input.label} value={text} onChange={(e) => setText(e.target.value)} maxLength={o.input.maxLength ?? 500} placeholder={o.input.placeholder} />
              </form>
            )}
            <div className="mt-6 flex justify-end gap-2">
              <Button variant="secondary" onClick={() => close(false)}>
                {o?.cancelLabel ?? "Cancel"}
              </Button>
              <Button variant={o?.danger ? "danger" : "primary"} onClick={() => close(true)}>
                {o?.confirmLabel ?? "Confirm"}
              </Button>
            </div>
            </FocusScope>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </Ctx.Provider>
  );
}
