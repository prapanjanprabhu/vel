import { Download } from "lucide-react";
import { useState } from "react";
import { AppShell } from "@/components/AppShell";
import { TrendChart } from "@/components/TrendChart";
import { Badge, Button, Card, Empty, ErrorBox, Loading, Notice, PageHeader, Select, Stat, Table, td, type Tone } from "@/components/ui";
import { formatMs, formatTime, relativeTime } from "@/lib/format";
import type { InsightFinding, InsightReport, InsightTrend } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

const sevTone = (s: string): Tone => (s === "high" ? "red" : s === "medium" ? "amber" : s === "low" ? "blue" : "slate");
const pct = (v: number | null) => (v === null ? "no data" : `${v.toFixed(v >= 99.99 ? 2 : 3)}%`);

function Inputs({ f }: { f: InsightFinding }) {
  return (
    <dl className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 text-xs text-slate-500">
      {Object.entries(f.inputs).map(([k, v]) => (
        <div key={k} className="flex gap-1">
          <dt>{k.replaceAll("_", " ")}:</dt>
          <dd className="font-mono">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

function MonitorTrend({ id, days }: { id: string; days: number }) {
  const t = useQuery<InsightTrend>(`/v1/insights/monitors/${id}?days=${days}`);
  if (t.error) return <ErrorBox message={t.error} onRetry={t.reload} />;
  if (!t.data) return <Loading />;
  const incidents = t.data.annotations.filter((a) => a.kind === "incident");
  const windows = t.data.annotations.filter((a) => a.kind === "maintenance");
  return (
    <div>
      <TrendChart days={t.data.days} annotations={t.data.annotations} />
      <p className="mt-1 text-xs text-slate-500">
        Bars: daily check success on a 90-100% scale (green 99.9%+, amber 99%+, red below; a thin grey line is a day with no data). Line: p95 latency. Red markers: incidents. Blue bands: maintenance.
      </p>
      <div className="mt-3 grid gap-4 md:grid-cols-2">
        <div>
          <h4 className="mb-1 text-sm font-semibold">Incidents ({incidents.length})</h4>
          {incidents.length === 0 ? (
            <p className="text-sm text-slate-500">None in this period.</p>
          ) : (
            <ul className="space-y-0.5 text-sm">
              {incidents.map((a, i) => (
                <li key={i}>
                  {formatTime(a.start)} {a.end ? `to ${formatTime(a.end)}` : <Badge tone="red">still open</Badge>} <span className="text-slate-500">({a.note})</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h4 className="mb-1 text-sm font-semibold">Maintenance ({windows.length})</h4>
          {windows.length === 0 ? (
            <p className="text-sm text-slate-500">None in this period.</p>
          ) : (
            <ul className="space-y-0.5 text-sm">
              {windows.map((a, i) => (
                <li key={i}>
                  {a.title}: {formatTime(a.start)}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

export default function Insights() {
  const [days, setDays] = useState(30);
  const [slo, setSlo] = useState("99.9");
  const [open, setOpen] = useState<string | null>(null);
  const r = useQuery<InsightReport>(`/v1/insights/report?days=${days}&slo=${slo}`, 120000);
  const d = r.data;
  const cell = (m: InsightReport["monitors"][number]) => (m.uptime === null ? "slate" : m.uptime >= (d?.slo ?? 99.9) ? "green" : m.uptime >= 99 ? "amber" : "red");

  return (
    <AppShell title="Reports">
      <PageHeader
        title="Reliability reports"
        subtitle="How your monitors performed, what keeps going wrong, and what is about to expire. Every finding shows the numbers behind it."
        actions={
          <div className="flex flex-wrap items-end gap-3">
            <Select label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
              <option value={365}>Last 365 days</option>
            </Select>
            <Select label="Uptime target" value={slo} onChange={(e) => setSlo(e.target.value)}>
              <option value="99">99%</option>
              <option value="99.5">99.5%</option>
              <option value="99.9">99.9%</option>
              <option value="99.95">99.95%</option>
              <option value="99.99">99.99%</option>
            </Select>
          </div>
        }
      />
      {r.error && <ErrorBox message={r.error} onRetry={r.reload} />}
      {r.loading && <Loading />}
      {d && (
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="Uptime" value={pct(d.totals.uptime)} note={`target ${d.slo}%`} tone={d.totals.uptime === null ? "slate" : d.totals.uptime >= d.slo ? "green" : "amber"} />
            <Stat label="Incidents" value={d.totals.incidents} note={`${d.totals.downtime_minutes} min of downtime`} tone={d.totals.incidents ? "amber" : "green"} />
            <Stat label="Mean time to resolve" value={d.totals.mttr_minutes === null ? "-" : `${d.totals.mttr_minutes} min`} note="resolved incidents only" />
            <Stat label="Findings" value={d.totals.findings} note="see below" tone={d.insights.some((i) => i.severity === "high") ? "red" : "slate"} />
          </div>

          <Card
            title="What needs attention"
            actions={
              <div className="flex gap-2">
                <a className="inline-flex items-center gap-1 text-sm underline" href={`/v1/insights/export?kind=monitors&days=${days}`} download>
                  <Download className="size-4" aria-hidden="true" /> Monitors CSV
                </a>
                <a className="inline-flex items-center gap-1 text-sm underline" href={`/v1/insights/export?kind=incidents&days=${days}`} download>
                  <Download className="size-4" aria-hidden="true" /> Incidents CSV
                </a>
              </div>
            }
          >
            {d.insights.length === 0 ? (
              <Empty>Nothing stands out. No rule found a problem in this period.</Empty>
            ) : (
              <ul className="divide-y divide-slate-500/10">
                {d.insights.map((f, i) => (
                  <li key={`${f.id}-${f.monitor_id ?? ""}-${i}`} className="py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={sevTone(f.severity)}>{f.severity}</Badge>
                      <span className="font-medium">{f.title}</span>
                      {f.monitor && <span className="text-sm text-slate-500">· {f.monitor}</span>}
                    </div>
                    <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{f.detail}</p>
                    <Inputs f={f} />
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="Monitors">
            {d.monitors.length === 0 ? (
              <Empty>No monitors yet.</Empty>
            ) : (
              <Table headers={["Monitor", "Uptime", "Check success", "Incidents", "Downtime", "MTTR", "Typical p95", "Worst hour p95", ""]}>
                {d.monitors.map((m) => (
                  <tr key={m.id}>
                    <td className={`${td} font-medium`}>
                      {m.name} {m.paused && <Badge>paused</Badge>}
                    </td>
                    <td className={td}>
                      <Badge tone={cell(m) as Tone}>{pct(m.uptime)}</Badge>
                    </td>
                    <td className={td}>{pct(m.success_rate)}</td>
                    <td className={td}>{m.incidents}</td>
                    <td className={td}>{m.downtime_minutes} min</td>
                    <td className={td}>{m.mttr_minutes === null ? "-" : `${m.mttr_minutes} min`}</td>
                    <td className={td}>{formatMs(m.p95_typical_ms)}</td>
                    <td className={td}>{formatMs(m.p95_worst_ms)}</td>
                    <td className={td}>
                      <Button variant="secondary" aria-label={`Trend for ${m.name}`} onClick={() => setOpen(open === m.id ? null : m.id)}>
                        {open === m.id ? "Hide" : "Trend"}
                      </Button>
                    </td>
                  </tr>
                ))}
              </Table>
            )}
            {open && (
              <div className="mt-4 border-t border-slate-500/15 pt-4">
                <MonitorTrend id={open} days={days} />
              </div>
            )}
          </Card>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Failures that happened together">
              {d.clusters.length === 0 ? (
                <Empty>No incidents on different monitors started within 10 minutes of each other.</Empty>
              ) : (
                <ul className="space-y-3 text-sm">
                  {d.clusters.map((c, i) => (
                    <li key={i}>
                      <p className="font-medium">{formatTime(c.start)}</p>
                      <p>{c.monitors.join(", ")}</p>
                      <p className="text-slate-500">{c.detail}</p>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Expiries">
              {d.expiries.length === 0 ? (
                <Empty>No certificate or domain expiry dates known yet.</Empty>
              ) : (
                <Table headers={["What", "Expires", "Left"]}>
                  {d.expiries.map((e, i) => (
                    <tr key={i}>
                      <td className={td}>
                        {e.kind === "certificate" ? "Certificate" : "Domain"}: {e.subject}
                      </td>
                      <td className={td}>{formatTime(e.expires_at)}</td>
                      <td className={td}>
                        <Badge tone={sevTone(e.severity)}>{e.days_left < 0 ? "expired" : `${e.days_left} days`}</Badge>
                      </td>
                    </tr>
                  ))}
                </Table>
              )}
            </Card>
          </div>

          {d.synthetic.length > 0 && (
            <Card title="Browser checks">
              <Table headers={["Check", "Runs", "Failed", "Failure rate"]}>
                {d.synthetic.map((s) => (
                  <tr key={s.id}>
                    <td className={`${td} font-medium`}>{s.name}</td>
                    <td className={td}>{s.runs}</td>
                    <td className={td}>{s.failures}</td>
                    <td className={td}>{s.runs ? `${Math.round(s.fail_rate * 100)}%` : "-"}</td>
                  </tr>
                ))}
              </Table>
            </Card>
          )}

          <Notice>
            <ul className="list-disc space-y-0.5 pl-4">
              {d.notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
              <li>Report generated {relativeTime(d.period.to)} for {formatTime(d.period.from)} to {formatTime(d.period.to)}.</li>
            </ul>
          </Notice>
        </div>
      )}
    </AppShell>
  );
}
