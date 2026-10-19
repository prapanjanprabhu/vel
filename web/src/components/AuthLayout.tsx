import { Globe2, Lock, ShieldCheck, Zap } from "lucide-react";
import dynamic from "next/dynamic";
import type { ReactNode } from "react";
import { ThemeToggle } from "./ThemeToggle";
import { VelMark } from "./VelMark";

// three.js is loaded only on the sign-in pages, only in the browser, and only after the page is interactive.
const HeroScene = dynamic(() => import("./HeroScene"), { ssr: false });

const points = [
  { Icon: Globe2, title: "Independent regions", text: "Checks from India, Europe and the US. An outage is confirmed only when two regions agree." },
  { Icon: ShieldCheck, title: "Security-first", text: "SSRF-safe checks, verified-domain security watch and a tamper-evident audit log anchored in Bitcoin." },
  { Icon: Zap, title: "Calm on-call", text: "Escalations, signed one-tap acknowledgements and public status pages that stay up when you do not." },
];

/** Split screen for sign in and sign up: pitch and live globe on the left, the form on the right. */
export function AuthLayout({ children, title, subtitle }: { children: ReactNode; title: string; subtitle: string }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[1.1fr_1fr]">
      <div className="aurora-layer" aria-hidden="true" />
      <aside className="relative hidden overflow-hidden bg-slate-950 text-slate-100 lg:flex lg:flex-col lg:justify-between lg:p-12">
        <div className="absolute inset-0 bg-[radial-gradient(60%_50%_at_30%_20%,rgb(99_102_241/0.35),transparent),radial-gradient(50%_50%_at_80%_80%,rgb(34_211_238/0.2),transparent)]" aria-hidden="true" />
        <HeroScene className="absolute -right-[18%] -top-[6%] h-[78%] w-[110%]" />
        <div className="relative z-10 flex items-center gap-2.5">
          <VelMark className="size-9" />
          <span className="text-xl font-semibold tracking-tight">Vel</span>
        </div>
        <div className="relative z-10 max-w-xl">
          <h2 className="text-4xl font-semibold leading-tight tracking-tight">
            Know about it <span className="gradient-text">before your customers do.</span>
          </h2>
          <ul className="mt-8 space-y-5">
            {points.map(({ Icon, title: t, text }) => (
              <li key={t} className="flex gap-3">
                <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-white/10 ring-1 ring-white/15 backdrop-blur">
                  <Icon className="size-4.5 text-brand-200" aria-hidden="true" />
                </span>
                <div>
                  <p className="text-sm font-medium">{t}</p>
                  <p className="text-sm text-slate-300">{text}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
        <p className="relative z-10 flex items-center gap-2 text-xs text-slate-400">
          <Lock className="size-3.5" aria-hidden="true" /> No tracking scripts. Strict content security policy. Open verification of audit proofs.
        </p>
      </aside>
      <main className="relative flex flex-col px-5 py-6 sm:px-10">
        <div className="flex items-center justify-between lg:justify-end">
          <div className="flex items-center gap-2 lg:hidden">
            <VelMark className="size-8" />
            <span className="text-lg font-semibold tracking-tight">Vel</span>
          </div>
          <ThemeToggle />
        </div>
        <div className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center py-10">
          <h1 className="text-3xl font-semibold tracking-tight">{title}</h1>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">{subtitle}</p>
          <div className="mt-8">{children}</div>
        </div>
      </main>
    </div>
  );
}
