import clsx from "clsx";
import { AlertTriangle, CheckCircle2, Info, Inbox, Loader2 } from "lucide-react";
import { useId, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";

const cx = clsx;

/** Raised surface. `interactive` adds a lift on hover (for clickable tiles). */
export function Card({ title, actions, children, className, interactive }: { title?: string; actions?: ReactNode; children: ReactNode; className?: string; interactive?: boolean }) {
  return (
    <section
      className={cx(
        "glass rounded-2xl p-5 shadow-card animate-rise",
        interactive && "transition duration-200 hover:-translate-y-0.5 hover:shadow-glow",
        className,
      )}
    >
      {(title || actions) && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          {title && <h2 className="text-base font-semibold tracking-tight">{title}</h2>}
          {actions}
        </div>
      )}
      {children}
    </section>
  );
}

/** A headline number with a label and an optional trend note. */
export function Stat({ label, value, note, tone = "slate", icon }: { label: string; value: ReactNode; note?: ReactNode; tone?: Tone; icon?: ReactNode }) {
  return (
    <div className="glass relative overflow-hidden rounded-2xl p-4 shadow-card animate-rise">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">{label}</p>
        {icon && <span className={cx("grid size-8 place-items-center rounded-lg", toneSoft[tone])}>{icon}</span>}
      </div>
      <p className="mt-2 text-3xl font-semibold tracking-tight tabular-nums">{value}</p>
      {note && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{note}</p>}
    </div>
  );
}

type Variant = "primary" | "secondary" | "danger" | "ghost";
const variants: Record<Variant, string> = {
  primary:
    "bg-brand-gradient text-white shadow-sm hover:shadow-glow hover:bg-[position:100%_50%] focus-visible:outline-brand-500 disabled:shadow-none transition-all duration-300",
  secondary:
    "border border-slate-300/80 bg-white/70 text-slate-800 hover:bg-white dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-100 dark:hover:bg-slate-700/70",
  danger: "bg-red-600 text-white hover:bg-red-500 shadow-sm",
  ghost: "text-slate-700 hover:bg-slate-500/10 dark:text-slate-200",
};

export function Button({ variant = "primary", className, type = "button", ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      type={type}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-sm font-medium transition active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-55",
        variants[variant],
        className,
      )}
      {...rest}
    />
  );
}

const inputCls =
  "block w-full rounded-lg border border-slate-300/80 bg-white/80 px-3 py-2 text-sm text-slate-900 shadow-sm outline-none transition placeholder:text-slate-400 focus:border-brand-500 focus:ring-4 focus:ring-brand-500/15 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-100";

export function Field({ label, hint, error, ...rest }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string; error?: string }) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-sm font-medium">
        {label}
      </label>
      <input id={id} className={inputCls} aria-describedby={hint ? `${id}-hint` : undefined} aria-invalid={error ? true : undefined} {...rest} />
      {hint && (
        <p id={`${id}-hint`} className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          {hint}
        </p>
      )}
      {error && <p className="mt-1 text-xs text-red-700 dark:text-red-400">{error}</p>}
    </div>
  );
}

export function TextArea({ label, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement> & { label: string }) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-sm font-medium">
        {label}
      </label>
      <textarea id={id} className={cx(inputCls, "min-h-24")} {...rest} />
    </div>
  );
}

export function Select({ label, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement> & { label: string }) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-sm font-medium">
        {label}
      </label>
      <select id={id} className={inputCls} {...rest}>
        {children}
      </select>
    </div>
  );
}

export type Tone = "green" | "red" | "amber" | "blue" | "slate";
const tones: Record<Tone, string> = {
  green: "bg-emerald-500/12 text-emerald-800 ring-emerald-500/25 dark:text-emerald-300",
  red: "bg-red-500/12 text-red-800 ring-red-500/25 dark:text-red-300",
  amber: "bg-amber-500/14 text-amber-900 ring-amber-500/30 dark:text-amber-300",
  blue: "bg-brand-500/12 text-brand-800 ring-brand-500/25 dark:text-brand-200",
  slate: "bg-slate-500/12 text-slate-700 ring-slate-500/20 dark:text-slate-300",
};
const toneSoft: Record<Tone, string> = {
  green: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-300",
  red: "bg-red-500/15 text-red-600 dark:text-red-300",
  amber: "bg-amber-500/15 text-amber-600 dark:text-amber-300",
  blue: "bg-brand-500/15 text-brand-600 dark:text-brand-300",
  slate: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
};
const dotTone: Record<Tone, string> = { green: "bg-emerald-500", red: "bg-red-500", amber: "bg-amber-500", blue: "bg-brand-500", slate: "bg-slate-400" };

/** A coloured dot; `live` adds a soft pulsing ring (used for "up" and "down" so state is not colour alone: it is also labelled by the badge text). */
export function StatusDot({ tone = "slate", live }: { tone?: Tone; live?: boolean }) {
  return (
    <span className="relative inline-flex size-2" aria-hidden="true">
      {live && <span className={cx("absolute inset-0 rounded-full animate-pulse-ring", dotTone[tone])} />}
      <span className={cx("relative inline-block size-2 rounded-full", dotTone[tone])} />
    </span>
  );
}

export function Badge({ tone = "slate", children, dot }: { tone?: Tone; children: ReactNode; dot?: boolean }) {
  return (
    <span className={cx("inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset", tones[tone])}>
      {dot && <StatusDot tone={tone} />}
      {children}
    </span>
  );
}

export function monitorTone(status: string | undefined, paused?: boolean): Tone {
  if (paused) return "slate";
  switch (status) {
    case "up":
      return "green";
    case "down":
      return "red";
    case "degraded":
    case "probing":
      return "amber";
    default:
      return "slate";
  }
}

export function MonitorBadge({ status, paused }: { status?: string; paused?: boolean }) {
  return (
    <Badge tone={monitorTone(status, paused)} dot>
      {paused ? "paused" : (status ?? "pending")}
    </Badge>
  );
}

export function severityTone(s: string): Tone {
  return s === "critical" ? "red" : s === "major" ? "amber" : "blue";
}

export function stateTone(s: string): Tone {
  return s === "open" ? "red" : s === "acknowledged" ? "amber" : s === "mitigated" ? "blue" : "green";
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex items-center justify-between gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-3.5 text-sm text-red-900 dark:text-red-200">
      <span className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <span>{message}</span>
      </span>
      {onRetry && (
        <Button variant="secondary" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function Notice({ children, tone = "blue" }: { children: ReactNode; tone?: Tone }) {
  const Icon = tone === "green" ? CheckCircle2 : tone === "amber" || tone === "red" ? AlertTriangle : Info;
  return (
    <div role="status" className={cx("flex gap-2.5 rounded-xl p-3.5 text-sm ring-1 ring-inset", tones[tone])}>
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <p role="status" className="flex items-center justify-center gap-2 py-8 text-sm text-slate-500 dark:text-slate-400">
      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
      {label}…
    </p>
  );
}

/** Placeholder block shown while content loads. */
export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cx("skeleton rounded-md", className)} />;
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
      <span className="grid size-10 place-items-center rounded-xl bg-slate-500/10">
        <Inbox className="size-5" aria-hidden="true" />
      </span>
      <p className="max-w-md">{children}</p>
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">{subtitle}</p>}
      </div>
      {actions}
    </div>
  );
}

export function Table({ headers, children }: { headers: string[]; children: ReactNode }) {
  return (
    <div className="-mx-2 overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-slate-500/15 text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
            {headers.map((h) => (
              <th key={h} scope="col" className="px-2 py-2.5 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-500/10 [&>tr]:transition-colors [&>tr:hover]:bg-brand-500/5">{children}</tbody>
      </table>
    </div>
  );
}

export const td = "px-2 py-3 align-top";
