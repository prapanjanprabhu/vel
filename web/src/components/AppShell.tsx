import * as Dropdown from "@radix-ui/react-dropdown-menu";
import * as Tooltip from "@radix-ui/react-tooltip";
import clsx from "clsx";
import {
  Activity,
  BellRing,
  CalendarClock,
  CreditCard,
  ChevronsUpDown,
  History,
  LogOut,
  Menu,
  MousePointerClick,
  PhoneCall,
  Settings,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
  Wrench,
  X,
  Globe,
  type LucideIcon,
} from "lucide-react";
import Head from "next/head";
import Link from "next/link";
import { useRouter } from "next/router";
import { useEffect, useState, type ReactNode } from "react";
import { errorMessage, post } from "@/lib/api";
import { useSession } from "@/lib/session";
import { DeletionBanner } from "./TeamLifecycle";
import { ThemeToggle } from "./ThemeToggle";
import { ErrorBox, Loading } from "./ui";
import { VelMark } from "./VelMark";

interface NavItem {
  href: string;
  label: string;
  Icon: LucideIcon;
}
const groups: { heading: string; items: NavItem[] }[] = [
  {
    heading: "Monitor",
    items: [
      { href: "/monitors", label: "Monitors", Icon: Activity },
      { href: "/incidents", label: "Incidents", Icon: ShieldAlert },
      { href: "/insights", label: "Reports", Icon: TrendingUp },
      { href: "/maintenance", label: "Maintenance", Icon: Wrench },
      { href: "/statuspages", label: "Status pages", Icon: Globe },
    ],
  },
  {
    heading: "Respond",
    items: [
      { href: "/alerts", label: "Alerts", Icon: BellRing },
      { href: "/oncall", label: "On-call", Icon: CalendarClock },
      { href: "/escalation", label: "Escalation", Icon: PhoneCall },
    ],
  },
  {
    heading: "Protect",
    items: [
      { href: "/security", label: "Security", Icon: ShieldCheck },
      { href: "/browser", label: "Browser checks", Icon: MousePointerClick },
      { href: "/audit", label: "Audit log", Icon: History },
    ],
  },
  { heading: "Account", items: [{ href: "/billing", label: "Billing", Icon: CreditCard }, { href: "/settings", label: "Settings", Icon: Settings }] },
];

function NavLinks({ onNavigate }: { onNavigate?: () => void }) {
  const router = useRouter();
  return (
    <nav aria-label="Main" className="space-y-6">
      {groups.map((g) => (
        <div key={g.heading}>
          <p className="mb-1.5 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">{g.heading}</p>
          <ul className="space-y-0.5">
            {g.items.map(({ href, label, Icon }) => {
              const active = router.pathname === href;
              return (
                <li key={href}>
                  <Link
                    href={href}
                    onClick={onNavigate}
                    aria-current={active ? "page" : undefined}
                    className={clsx(
                      "group relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium no-underline transition",
                      active ? "bg-brand-500/12 text-brand-700 dark:text-brand-200" : "text-slate-600 hover:bg-slate-500/8 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white",
                    )}
                  >
                    {active && <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-brand-gradient" aria-hidden="true" />}
                    <Icon className={clsx("size-4.5 shrink-0", active ? "text-brand-600 dark:text-brand-300" : "text-slate-400 group-hover:text-slate-600 dark:group-hover:text-slate-200")} aria-hidden="true" />
                    {label}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

function initials(email: string | undefined): string {
  const name = (email ?? "?").split("@")[0] ?? "?";
  return name.slice(0, 2).toUpperCase();
}

/** Wraps every signed-in page: redirects anonymous visitors to /login and renders the navigation chrome. */
export function AppShell({ title, children }: { title: string; children: ReactNode }) {
  const { status, me, problem, logout, adopt } = useSession();
  const router = useRouter();
  const [switchError, setSwitchError] = useState("");
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (status === "anonymous") void router.replace("/login");
  }, [status, router]);

  if (status === "loading") return <Loading label="Loading your session" />;
  if (status === "anonymous") {
    return problem ? (
      <div className="mx-auto max-w-md p-6">
        <ErrorBox message={problem} onRetry={() => window.location.reload()} />
      </div>
    ) : (
      <Loading label="Redirecting to sign in" />
    );
  }

  const memberships = me?.profile.memberships ?? [];
  const team = memberships.find((m) => m.tenant_id === me?.tenant_id);

  async function switchTenant(id: string) {
    setSwitchError("");
    try {
      const res = await post<{ csrf_token: string }>("/v1/auth/switch-tenant", { tenant_id: id });
      await adopt(res.csrf_token);
      router.reload();
    } catch (e) {
      setSwitchError(errorMessage(e));
    }
  }

  return (
    <Tooltip.Provider delayDuration={300}>
      <Head>
        <title>{`${title} · Vel`}</title>
      </Head>
      <div className="aurora-layer" aria-hidden="true" />
      <a href="#content" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-lg focus:bg-white focus:px-3 focus:py-2 focus:text-sm focus:shadow-lg dark:focus:bg-slate-900">
        Skip to content
      </a>
      <div className="lg:grid lg:grid-cols-[16rem_1fr]">
        {/* Desktop sidebar */}
        <aside className="glass sticky top-0 hidden h-screen flex-col gap-6 overflow-y-auto border-y-0 border-l-0 p-4 lg:flex">
          <Link href="/monitors" className="flex items-center gap-2.5 px-2 py-1 no-underline">
            <VelMark className="size-8" />
            <span className="text-lg font-semibold tracking-tight text-slate-900 dark:text-white">Vel</span>
          </Link>
          <NavLinks />
          <p className="mt-auto px-3 text-[11px] text-slate-500">
            External monitoring and security watch.
            <br />
            Nothing is installed on your servers.
          </p>
        </aside>

        <div className="min-w-0">
          <header className="glass sticky top-0 z-30 flex items-center gap-3 border-x-0 border-t-0 px-4 py-2.5 sm:px-6">
            <button className="grid size-9 place-items-center rounded-lg hover:bg-slate-500/10 lg:hidden" aria-label="Open navigation" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
              {open ? <X className="size-5" aria-hidden="true" /> : <Menu className="size-5" aria-hidden="true" />}
            </button>
            <Link href="/monitors" className="flex items-center gap-2 no-underline lg:hidden">
              <VelMark className="size-7" />
            </Link>

            <div className="ml-auto flex items-center gap-2">
              {memberships.length > 1 ? (
                <label className="flex items-center gap-1 text-sm">
                  <span className="sr-only">Team</span>
                  <select
                    className="rounded-lg border border-slate-300/70 bg-white/70 px-2.5 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900/60"
                    value={me?.tenant_id ?? ""}
                    onChange={(e) => void switchTenant(e.target.value)}
                  >
                    {memberships.map((m) => (
                      <option key={m.tenant_id} value={m.tenant_id}>
                        {m.name}
                      </option>
                    ))}
                  </select>
                </label>
              ) : (
                team && <span className="hidden rounded-lg bg-slate-500/10 px-2.5 py-1 text-sm font-medium sm:inline">{team.name}</span>
              )}
              <ThemeToggle />
              <Dropdown.Root modal={false}>
                <Dropdown.Trigger aria-label="Account menu" className="flex items-center gap-2 rounded-lg p-1 pr-2 transition hover:bg-slate-500/10">
                  <span className="grid size-8 place-items-center rounded-full bg-brand-gradient text-xs font-semibold text-white">{initials(me?.profile.email)}</span>
                  <ChevronsUpDown className="size-3.5 text-slate-500" aria-hidden="true" />
                </Dropdown.Trigger>
                <Dropdown.Portal>
                  <Dropdown.Content align="end" sideOffset={8} className="menu-content glass z-50 w-64 rounded-xl p-1.5 shadow-xl">
                    <div className="px-2.5 py-2">
                      <p className="truncate text-sm font-medium">{me?.profile.email}</p>
                      <p className="text-xs text-slate-500">
                        {team?.name} · {me?.role}
                      </p>
                    </div>
                    <Dropdown.Separator className="my-1 h-px bg-slate-500/15" />
                    <Dropdown.Item asChild>
                      <Link href="/settings" className="flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-sm text-inherit no-underline outline-none data-[highlighted]:bg-brand-500/10">
                        <Settings className="size-4" aria-hidden="true" /> Account and team
                      </Link>
                    </Dropdown.Item>
                    <Dropdown.Item asChild>
                      <Link href="/verify" className="flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-sm text-inherit no-underline outline-none data-[highlighted]:bg-brand-500/10">
                        <TrendingUp className="size-4" aria-hidden="true" /> Verify an audit proof
                      </Link>
                    </Dropdown.Item>
                    <Dropdown.Separator className="my-1 h-px bg-slate-500/15" />
                    <Dropdown.Item onSelect={() => void logout()} className="flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-2 text-sm text-red-600 outline-none data-[highlighted]:bg-red-500/10 dark:text-red-300">
                      <LogOut className="size-4" aria-hidden="true" /> Sign out
                    </Dropdown.Item>
                  </Dropdown.Content>
                </Dropdown.Portal>
              </Dropdown.Root>
            </div>
          </header>

          {open && (
            <div className="glass border-x-0 border-t-0 p-4 lg:hidden">
              <NavLinks onNavigate={() => setOpen(false)} />
            </div>
          )}

          <main id="content" className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
            {switchError && (
              <div className="mb-4">
                <ErrorBox message={switchError} />
              </div>
            )}
            <DeletionBanner />
            {children}
          </main>
        </div>
      </div>
    </Tooltip.Provider>
  );
}
