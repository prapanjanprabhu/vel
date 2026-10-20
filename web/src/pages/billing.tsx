import { useRouter } from "next/router";
import { useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Loading, Notice, PageHeader, type Tone } from "@/components/ui";
import { errorMessage, post } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { BillingSummary } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

const STATUS: Record<string, { label: string; tone: Tone }> = {
  none: { label: "no subscription", tone: "slate" },
  active: { label: "active", tone: "green" },
  trialing: { label: "trial", tone: "blue" },
  past_due: { label: "payment failed", tone: "amber" },
  unpaid: { label: "unpaid", tone: "red" },
  incomplete: { label: "incomplete", tone: "amber" },
  canceled: { label: "canceled", tone: "slate" },
};

const METERS: { key: "monitors" | "status_pages" | "synthetic_checks" | "security_domains"; label: string }[] = [
  { key: "monitors", label: "Monitors" },
  { key: "status_pages", label: "Status pages" },
  { key: "security_domains", label: "Security-watch domains" },
  { key: "synthetic_checks", label: "Browser checks" },
];

function Meter({ label, used, limit }: { label: string; used: number; limit: number }) {
  const over = used > limit;
  const full = limit > 0 && used >= limit;
  return (
    <div>
      <div className="flex items-baseline justify-between text-sm">
        <span>{label}</span>
        <span className={over ? "font-medium text-red-600 dark:text-red-400" : ""}>
          {used} of {limit}
        </span>
      </div>
      <progress className="meter mt-1 w-full" max={Math.max(limit, 1)} value={Math.min(used, Math.max(limit, 1))} data-state={over ? "over" : full ? "full" : "ok"} aria-label={`${label}: ${used} of ${limit} used`} />
    </div>
  );
}

export default function Billing() {
  const { can } = useSession();
  const router = useRouter();
  const data = useQuery<BillingSummary>(can("owner") ? "/v1/billing" : null, 60000);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const flash = typeof router.query.checkout === "string" ? router.query.checkout : "";

  async function go(path: string, body: unknown, key: string) {
    setError("");
    setBusy(key);
    try {
      const r = await post<{ url: string }>(path, body);
      window.location.assign(r.url);
    } catch (e) {
      setError(errorMessage(e));
      setBusy("");
    }
  }

  const s = data.data;
  const subscribed = s?.status === "active" || s?.status === "trialing" || s?.status === "past_due";
  return (
    <AppShell title="Billing">
      <PageHeader title="Plan and billing" subtitle="Your plan decides how much you can monitor. Payments are handled by the payment provider; Vel never sees card details." />
      {!can("owner") && (
        <Card>
          <Empty>Only the team owner can see and change billing.</Empty>
        </Card>
      )}
      {flash === "success" && (
        <div className="mb-4">
          <Notice tone="green">Thanks! Your payment is being confirmed. The plan updates within a minute or so; refresh if it has not changed yet.</Notice>
        </div>
      )}
      {flash === "cancelled" && (
        <div className="mb-4">
          <Notice>Checkout was cancelled. Nothing was charged.</Notice>
        </div>
      )}
      {error && <ErrorBox message={error} />}
      {data.error && <ErrorBox message={data.error} onRetry={data.reload} />}
      {data.loading && <Loading />}
      {s && (
        <div className="space-y-4">
          <Card
            title={`${s.plan_name} plan`}
            actions={
              <Badge tone={STATUS[s.status]?.tone ?? "slate"} dot>
                {STATUS[s.status]?.label ?? s.status}
              </Badge>
            }
          >
            {s.status === "past_due" && s.grace_ends_at && (
              <div className="mb-3">
                <Notice tone="amber">The last payment failed. Your plan stays active until {formatTime(s.grace_ends_at)} while the provider retries. Update your payment method to avoid dropping to the free plan.</Notice>
              </div>
            )}
            {s.cancel_at_period_end && s.current_period_end && (
              <div className="mb-3">
                <Notice>Your subscription ends on {formatTime(s.current_period_end)}. After that the team moves to the free plan.</Notice>
              </div>
            )}
            {s.over_limit.length > 0 && (
              <div className="mb-3">
                <Notice tone="amber">
                  You are over the limit of this plan for: {s.over_limit.join(", ").replaceAll("_", " ")}. Nothing has been deleted and existing items keep working, but you cannot add more until you upgrade or remove some.
                </Notice>
              </div>
            )}
            <div className="grid gap-4 sm:grid-cols-2">
              {METERS.map((m) => (
                <Meter key={m.key} label={m.label} used={s.usage[m.key]} limit={s.limits[m.key]} />
              ))}
            </div>
            <p className="mt-3 text-xs text-slate-500">
              Minimum check interval: {s.limits.min_interval_s / 60} min · Team members: {s.usage.members}
              {s.current_period_end && !s.cancel_at_period_end ? ` · Renews ${formatTime(s.current_period_end)}` : ""}
            </p>
            {s.has_customer && s.billing_configured && (
              <div className="mt-4">
                <Button variant="secondary" disabled={busy === "portal"} onClick={() => void go("/v1/billing/portal", {}, "portal")}>
                  Manage payment, invoices or cancel
                </Button>
              </div>
            )}
          </Card>

          <Card title="Plans">
            {!s.billing_configured && <Notice>Online payments are not set up on this installation, so plans are assigned by the operator. The limits below still apply.</Notice>}
            <div className="mt-3 grid gap-4 md:grid-cols-3">
              {s.plans.map((p) => (
                <div key={p.id} className={`rounded-xl border p-4 ${p.current ? "border-brand-500 ring-2 ring-brand-500/20" : "border-slate-500/20"}`}>
                  <h3 className="flex items-center gap-2 font-semibold">
                    {p.name} {p.current && <Badge tone="blue">current</Badge>}
                  </h3>
                  <ul className="mt-2 space-y-0.5 text-sm text-slate-600 dark:text-slate-400">
                    <li>
                      {p.limits.monitors} monitors, from {p.limits.min_interval_s / 60}-minute checks
                    </li>
                    <li>{p.limits.status_pages} status page(s)</li>
                    <li>{p.limits.security_domains} security-watch domain(s)</li>
                    <li>{p.limits.synthetic_checks} browser check(s)</li>
                  </ul>
                  {p.available && !p.current && !subscribed && (
                    <Button className="mt-3 w-full" disabled={busy === p.id} onClick={() => void go("/v1/billing/checkout", { plan: p.id }, p.id)}>
                      Choose {p.name}
                    </Button>
                  )}
                  {p.available && !p.current && subscribed && <p className="mt-3 text-xs text-slate-500">Change plans from the billing portal above.</p>}
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}
    </AppShell>
  );
}
