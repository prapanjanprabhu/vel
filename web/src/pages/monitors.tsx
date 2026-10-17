import Link from "next/link";
import { useState } from "react";
import { AppShell } from "@/components/AppShell";
import { MonitorForm } from "@/components/MonitorForm";
import { Button, Card, Empty, ErrorBox, Loading, MonitorBadge, Notice, PageHeader, Table, td } from "@/components/ui";
import { relativeTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Monitor } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

export default function Monitors() {
  const { can } = useSession();
  const { data, error, loading, reload } = useQuery<{ monitors: Monitor[]; next_cursor: string | null }>("/v1/monitors?limit=100", 15000);
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<Monitor | null>(null);

  return (
    <AppShell title="Monitors">
      <PageHeader
        title="Monitors"
        subtitle="Checks run from India, Europe and the US; an outage is confirmed when two regions agree."
        actions={can("member") && !creating && <Button onClick={() => setCreating(true)}>New monitor</Button>}
      />
      {created?.ping_token && (
        <div className="mb-4">
          <Notice tone="green">
            <p className="font-medium">Heartbeat created. Copy the ping URL now; the token is shown only once.</p>
            <p className="mt-1 break-all font-mono text-xs">{`${window.location.origin}/hb/${created.ping_token}`}</p>
          </Notice>
        </div>
      )}
      {creating && (
        <Card title="New monitor" className="mb-4">
          <MonitorForm
            onCancel={() => setCreating(false)}
            onCreated={(m) => {
              setCreating(false);
              setCreated(m);
              reload();
            }}
          />
        </Card>
      )}
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && <Loading />}
      {data && (
        <Card>
          {data.monitors.length === 0 ? (
            <Empty>No monitors yet. Create one to start checking.</Empty>
          ) : (
            <Table headers={["Name", "Type", "Target", "Status", "Since", "Every"]}>
              {data.monitors.map((m) => (
                <tr key={m.id}>
                  <td className={td}>
                    <Link href={{ pathname: "/monitor", query: { id: m.id } }} className="font-medium">
                      {m.name}
                    </Link>
                  </td>
                  <td className={td}>{m.type}</td>
                  <td className={`${td} max-w-xs truncate`}>{m.type === "heartbeat" ? "ping URL" : m.target}</td>
                  <td className={td}>
                    <MonitorBadge status={m.state?.status} paused={m.paused} />
                  </td>
                  <td className={td}>{relativeTime(m.state?.since)}</td>
                  <td className={td}>{m.type === "heartbeat" ? `${String(m.config.expected_every_s ?? "")}s` : `${m.interval_s}s`}</td>
                </tr>
              ))}
            </Table>
          )}
          {data.next_cursor && <p className="mt-3 text-xs text-slate-500">Showing the first 100 monitors.</p>}
        </Card>
      )}
    </AppShell>
  );
}
