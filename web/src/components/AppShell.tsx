import Head from "next/head";
import Link from "next/link";
import { useRouter } from "next/router";
import { useEffect, type ReactNode } from "react";
import { post, errorMessage } from "@/lib/api";
import { useSession } from "@/lib/session";
import { ErrorBox, Loading } from "./ui";
import { useState } from "react";

const nav = [
  { href: "/monitors", label: "Monitors" },
  { href: "/incidents", label: "Incidents" },
  { href: "/oncall", label: "On-call" },
  { href: "/escalation", label: "Escalation" },
  { href: "/alerts", label: "Alerts" },
  { href: "/maintenance", label: "Maintenance" },
  { href: "/statuspages", label: "Status pages" },
  { href: "/security", label: "Security" },
  { href: "/audit", label: "Audit log" },
  { href: "/settings", label: "Settings" },
];

/** Wraps every signed-in page: redirects anonymous visitors to /login and renders navigation. */
export function AppShell({ title, children }: { title: string; children: ReactNode }) {
  const { status, me, problem, logout, adopt } = useSession();
  const router = useRouter();
  const [switchError, setSwitchError] = useState("");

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
    <>
      <Head>
        <title>{`${title} · Vel`}</title>
      </Head>
      <header className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <Link href="/monitors" className="text-lg font-bold text-slate-900 no-underline dark:text-slate-100">
            Vel
          </Link>
          <nav aria-label="Main" className="flex flex-1 flex-wrap gap-x-4 gap-y-1 text-sm">
            {nav.map((n) => (
              <Link key={n.href} href={n.href} aria-current={router.pathname === n.href ? "page" : undefined} className={router.pathname === n.href ? "font-semibold underline" : ""}>
                {n.label}
              </Link>
            ))}
          </nav>
          <div className="flex items-center gap-3 text-sm">
            {memberships.length > 1 && (
              <label className="flex items-center gap-1">
                <span className="sr-only">Team</span>
                <select
                  className="rounded border border-slate-300 bg-white px-2 py-1 dark:border-slate-700 dark:bg-slate-900"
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
            )}
            <span className="text-slate-600 dark:text-slate-400" title={`Role: ${me?.role}`}>
              {me?.profile.email}
            </span>
            <button className="underline" onClick={() => void logout()}>
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">
        {switchError && <ErrorBox message={switchError} />}
        {children}
      </main>
    </>
  );
}
