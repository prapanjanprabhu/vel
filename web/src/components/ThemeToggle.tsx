import * as Dropdown from "@radix-ui/react-dropdown-menu";
import { Check, Monitor, Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";

type Pref = "system" | "light" | "dark";

function apply(pref: Pref) {
  const dark = pref === "dark" || (pref === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
}

function read(): Pref {
  try {
    const v = localStorage.getItem("vel-theme");
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

const items: { p: Pref; label: string; Icon: typeof Sun }[] = [
  { p: "light", label: "Light", Icon: Sun },
  { p: "dark", label: "Dark", Icon: Moon },
  { p: "system", label: "System", Icon: Monitor },
];

/** Light / dark / system. The choice is a per-browser convenience kept in localStorage. */
export function ThemeToggle() {
  const [pref, setPref] = useState<Pref>("system");
  useEffect(() => {
    // Read after mount so server and client markup match.
    // eslint-disable-next-line react-hooks/set-state-in-effect -- one-time sync from localStorage
    setPref(read());
  }, []);
  useEffect(() => {
    if (pref !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const on = () => apply("system");
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [pref]);

  function choose(p: Pref) {
    setPref(p);
    try {
      if (p === "system") localStorage.removeItem("vel-theme");
      else localStorage.setItem("vel-theme", p);
    } catch {
      /* private mode: the choice applies to this page view only */
    }
    apply(p);
  }
  const Icon = pref === "dark" ? Moon : pref === "light" ? Sun : Monitor;
  return (
    <Dropdown.Root modal={false}>
      <Dropdown.Trigger aria-label="Change theme" className="grid size-9 place-items-center rounded-lg text-slate-600 transition hover:bg-slate-500/10 dark:text-slate-300">
        <Icon className="size-4" aria-hidden="true" />
      </Dropdown.Trigger>
      <Dropdown.Portal>
        <Dropdown.Content align="end" sideOffset={8} className="menu-content glass z-50 min-w-36 rounded-xl p-1 shadow-xl">
          {items.map((i) => (
            <Dropdown.Item key={i.p} onSelect={() => choose(i.p)} className="flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-sm outline-none data-[highlighted]:bg-brand-500/10">
              <i.Icon className="size-4" aria-hidden="true" />
              <span className="flex-1">{i.label}</span>
              {pref === i.p && <Check className="size-4 text-brand-500" aria-hidden="true" />}
            </Dropdown.Item>
          ))}
        </Dropdown.Content>
      </Dropdown.Portal>
    </Dropdown.Root>
  );
}
