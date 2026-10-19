import Link from "next/link";
import { useRouter } from "next/router";
import { useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Sparkline } from "@/components/Sparkline";
import { Badge, Button, Card, Empty, ErrorBox, Loading, MonitorBadge, Notice, PageHeader, Table, td } from "@/components/ui";
import { del, errorMessage, patch, post } from "@/lib/api";
import { formatMs, formatPct, formatTime, relativeTime } from "@/lib/format";
import { useDialogs } from "@/components/dialogs";
import { useSession } from "@/lib/session";
import type { CheckResult, Monitor, Uptime } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default function MonitorPage() {
  const router = useRouter();
  const raw = router.query.id;
  const id = typeof raw === "string" && UUID.test(raw) ? raw : null;
  const { can } = useSession();
  const { confirm } = useDialogs();
  const [hours, setHours] = useState(24);
  const monitor = useQuery<Monitor>(id ? `/v1/monitors/${id}` : null, 15000);
  const uptime = useQuery<Uptime>(id ? `/v1/monitors/${id}/uptime?hours=${hours}` : null, 30000);
  const results = useQuery<{ results: CheckResult[] }>(id ? `/v1/monitors/${id}/results?limit=60` : null, 15000);
  const [actionError, setActionError] = useState("");
  const [newToken, setNewToken] = useState("");

  async function act(fn: () => Promise<unknown>) {
    setActionError("");
    try {
      await fn();
      monitor.reload();
    } catch (e) {
      setActionError(errorMessage(e));
    }
  }

  const m = monitor.data;
  return (
    <AppShell title={m?.name ?? "Monitor"}>
      {router.isReady && !id && <ErrorBox message="That monitor link is not valid." />}
      {monitor.error && <ErrorBox message={monitor.error} onRetry={monitor.reload} />}
      {monitor.loading && <Loading />}
      {m && (
        <>
          <PageHeader
            title={m.name}
            subtitle={m.type === "heartbeat" ? "Heartbeat monitor" : `${m.type.toUpperCase()} · ${m.target}`}
            actions={
              can("member") && (
                <div className="flex gap-2">
                  <Button variant="secondary" onClick={() => void act(() => patch(`/v1/monitors/${m.id}`, { paused: !m.paused }))}>
                    {m.paused ? "Resume" : "Pause"}
                  </Button>
                  <Button
                    variant="danger"
                    onClick={() => {
                      void confirm({ title: `Delete "${m.name}"?`, description: "Its check history and open incidents' links are deleted. This cannot be undone.", confirmLabel: "Delete monitor", danger: true }).then((ok) => {
                        if (!ok) return;
                        void act(async () => {
                          await del(`/v1/monitors/${m.id}`);
                          await router.replace("/monitors");
                        });
                      });
                    }}
                  >
                    Delete
                  </Button>
                </div>
              )
            }
          />
          {actionError && <ErrorBox message={actionError} />}
          <div className="mb-4 grid gap-4 md:grid-cols-3">
            <Card title="Status">
              <MonitorBadge status={m.state?.status} paused={m.paused} />
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">Since {formatTime(m.state?.since)}</p>
              {m.type === "heartbeat" && <p className="text-sm text-slate-600 dark:text-slate-400">Last ping {relativeTime(m.last_ping_at)}</p>}
            </Card>
            <Card
              title="Uptime"
              actions={
                <select aria-label="Uptime window" className="rounded border border-slate-300 bg-white px-1 text-sm dark:border-slate-700 dark:bg-slate-900" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                  <option value={24}>24 hours</option>
                  <option value={168}>7 days</option>
                </select>
              }
            >
              {uptime.data ? (
                <>
                  <p className="text-2xl font-semibold">{formatPct(uptime.data.uptime_pct)}</p>
                  <p className="text-sm text-slate-600 dark:text-slate-400">
                    {uptime.data.ok}/{uptime.data.checks} checks · avg {formatMs(uptime.data.avg_latency_ms)} · p95 {formatMs(uptime.data.p95_latency_ms)}
                  </p>
                </>
              ) : (
                <Loading />
              )}
            </Card>
            <Card title="By region">
              {uptime.data?.by_region.length ? (
                <ul className="space-y-1 text-sm">
                  {uptime.data.by_region.map((r) => (
                    <li key={r.region} className="flex justify-between">
                      <span className="uppercase">{r.region}</span>
                      <span>{r.checks ? `${((r.ok / r.checks) * 100).toFixed(1)}%` : "-"}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <Empty>No checks yet.</Empty>
              )}
            </Card>
          </div>

          {m.type === "heartbeat" && (
            <Card title="Ping URL" className="mb-4">
              <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">The token is stored hashed and cannot be shown again. Rotating issues a new URL and disables the old one at once.</p>
              {newToken && (
                <div className="mb-2">
                  <Notice tone="green">
                    <p className="break-all font-mono text-xs">{`${window.location.origin}/hb/${newToken}`}</p>
                  </Notice>
                </div>
              )}
              {can("member") && (
                <Button
                  variant="secondary"
                  onClick={() => void act(async () => setNewToken((await post<Monitor>(`/v1/monitors/${m.id}/rotate-token`)).ping_token ?? ""))}
                >
                  Rotate token
                </Button>
              )}
            </Card>
          )}

          {m.type !== "heartbeat" && (
            <Card title="Recent checks">
              {results.data ? (
                results.data.results.length === 0 ? (
                  <Empty>No results yet. The first check runs shortly after creation.</Empty>
                ) : (
                  <>
                    <Sparkline results={results.data.results} />
                    <Table headers={["When", "Region", "Result", "Latency", "Detail"]}>
                      {results.data.results.slice(0, 25).map((r) => (
                        <tr key={`${r.checked_at}-${r.region}`}>
                          <td className={td}>{formatTime(r.checked_at)}</td>
                          <td className={`${td} uppercase`}>{r.region}</td>
                          <td className={td}>{r.ok ? <Badge tone="green">ok</Badge> : <Badge tone="red">{r.error_class ?? "failed"}</Badge>}</td>
                          <td className={td}>{formatMs(r.latency_ms)}</td>
                          <td className={td}>{r.status_code ?? ""}</td>
                        </tr>
                      ))}
                    </Table>
                  </>
                )
              ) : (
                <Loading />
              )}
            </Card>
          )}
          <p className="mt-4 text-sm">
            <Link href="/monitors">← All monitors</Link>
          </p>
        </>
      )}
    </AppShell>
  );
}
