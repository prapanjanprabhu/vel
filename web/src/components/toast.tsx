import * as Toast from "@radix-ui/react-toast";
import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { createContext, useCallback, useContext, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";

type ToastTone = "success" | "error" | "info";
interface Item {
  id: number;
  title: string;
  description?: string;
  tone: ToastTone;
}
interface Ctx {
  push: (t: Omit<Item, "id" | "tone"> & { tone?: ToastTone }) => void;
}
const ToastCtx = createContext<Ctx>({ push: () => {} });

/** Non-blocking feedback ("Saved", "Scan scheduled"). Errors stay as inline alerts next to the form, not here. */
export const useToast = () => useContext(ToastCtx);

const icon = { success: CheckCircle2, error: AlertTriangle, info: Info };
const iconTone = { success: "text-emerald-500", error: "text-red-500", info: "text-brand-500" };

let nextId = 1;
const noSubscribe = () => () => {};

// The viewport renders an inline style attribute, which the strict CSP forbids in static HTML. It is therefore
// mounted only in the browser (DOM style updates are allowed; markup style attributes are not).

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Item[]>([]);
  const push = useCallback<Ctx["push"]>((t) => setItems((cur) => [...cur.slice(-3), { id: nextId++, tone: "success", ...t }]), []);
  const value = useMemo(() => ({ push }), [push]);
  const inBrowser = useSyncExternalStore(noSubscribe, () => true, () => false);
  return (
    <ToastCtx.Provider value={value}>
      <Toast.Provider duration={5000} swipeDirection="right" label="Notification">
        {children}
        {items.map((t) => {
          const Icon = icon[t.tone];
          return (
            <Toast.Root key={t.id} onOpenChange={(open) => !open && setItems((cur) => cur.filter((x) => x.id !== t.id))} className="toast-root glass flex items-start gap-3 rounded-xl p-3.5 shadow-xl">
              <Icon className={`mt-0.5 size-5 shrink-0 ${iconTone[t.tone]}`} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <Toast.Title className="text-sm font-medium">{t.title}</Toast.Title>
                {t.description && <Toast.Description className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">{t.description}</Toast.Description>}
              </div>
              <Toast.Close aria-label="Dismiss" className="rounded p-1 text-slate-500 hover:bg-slate-500/10">
                <X className="size-4" aria-hidden="true" />
              </Toast.Close>
            </Toast.Root>
          );
        })}
        {inBrowser && <Toast.Viewport className="fixed bottom-4 right-4 z-[60] flex w-[min(92vw,22rem)] flex-col gap-2 outline-none" />}
      </Toast.Provider>
    </ToastCtx.Provider>
  );
}
