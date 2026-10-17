import Link from "next/link";
import { useRouter } from "next/router";
import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Loading, Notice, PageHeader, TextArea, severityTone, stateTone } from "@/components/ui";
import { ApiError, errorMessage, post, put } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { IncidentDetail, Postmortem } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const actionsFor: Record<string, { action: string; label: string }[]> = {
  open: [
    { action: "acknowledge", label: "Acknowledge" },
    { action: "mitigate", label: "Mitigated" },
    { action: "resolve", label: "Resolve" },
  ],
  acknowledged: [
    { action: "mitigate", label: "Mitigated" },
    { action: "resolve", label: "Resolve" },
  ],
  mitigated: [{ action: "resolve", label: "Resolve" }],
  resolved: [],
};

export default function IncidentPage() {
  const router = useRouter();
  const raw = router.query.id;
  const id = typeof raw === "string" && UUID.test(raw) ? raw : null;
  const { can } = useSession();
  const inc = useQuery<IncidentDetail>(id ? `/v1/incidents/${id}` : null, 10000);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");

  async function run(fn: () => Promise<unknown>) {
    setError("");
    try {
      await fn();
      inc.reload();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function addNote(e: FormEvent) {
    e.preventDefault();
    if (!note.trim()) return;
    await run(async () => {
      await post(`/v1/incidents/${id}/notes`, { body: note.trim() });
      setNote("");
    });
  }

  const i = inc.data;
  return (
    <AppShell title={i?.title ?? "Incident"}>
      {router.isReady && !id && <ErrorBox message="That incident link is not valid." />}
      {inc.error && <ErrorBox message={inc.error} onRetry={inc.reload} />}
      {inc.loading && <Loading />}
      {i && (
        <>
          <PageHeader
            title={i.title}
            subtitle={`Opened ${formatTime(i.opened_at)} · ${i.source === "monitor" ? "opened automatically by a monitor" : "declared manually"}`}
            actions={
              <div className="flex items-center gap-2">
                <Badge tone={severityTone(i.severity)}>{i.severity}</Badge>
                <Badge tone={stateTone(i.state)}>{i.state}</Badge>
              </div>
            }
          />
          {error && <ErrorBox message={error} />}
          {can("member") && (actionsFor[i.state] ?? []).length > 0 && (
            <div className="mb-4 flex flex-wrap gap-2">
              {(actionsFor[i.state] ?? []).map((a) => (
                <Button key={a.action} variant={a.action === "resolve" ? "primary" : "secondary"} onClick={() => void run(() => post(`/v1/incidents/${i.id}/${a.action}`))}>
                  {a.label}
                </Button>
              ))}
            </div>
          )}
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Timeline" className="lg:col-span-2">
              {i.events.length === 0 ? (
                <Empty>No events.</Empty>
              ) : (
                <ol className="space-y-3">
                  {[...i.events].reverse().map((ev) => (
                    <li key={ev.id} className="border-l-2 border-slate-300 pl-3 dark:border-slate-700">
                      <p className="text-xs text-slate-500">
                        {formatTime(ev.at)} · {ev.actor_kind}
                      </p>
                      <p className="text-sm">
                        <span className="font-medium">{ev.kind.replace(/_/g, " ")}</span>
                        {ev.body ? `: ${ev.body}` : ""}
                      </p>
                    </li>
                  ))}
                </ol>
              )}
              {can("member") && (
                <form onSubmit={addNote} className="mt-4 space-y-2" aria-label="Add note">
                  <TextArea label="Add a note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} />
                  <Button type="submit" variant="secondary" disabled={!note.trim()}>
                    Add note
                  </Button>
                </form>
              )}
            </Card>
            <div className="space-y-4">
              {i.monitor_id && (
                <Card title="Monitor">
                  <Link href={{ pathname: "/monitor", query: { id: i.monitor_id } }}>View monitor</Link>
                </Card>
              )}
              {i.state === "resolved" && id && <PostmortemCard id={id} canWrite={can("member")} />}
            </div>
          </div>
        </>
      )}
    </AppShell>
  );
}

function PostmortemCard({ id, canWrite }: { id: string; canWrite: boolean }) {
  const pm = useQuery<Postmortem>(`/v1/incidents/${id}/postmortem`);
  const [rootCause, setRootCause] = useState<string | null>(null);
  const [impact, setImpact] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const missing = pm.error !== undefined; // 404 until a draft is generated

  async function generate() {
    setError("");
    try {
      await post(`/v1/incidents/${id}/postmortem`);
      pm.reload();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function save() {
    setError("");
    setSaved(false);
    try {
      await put(`/v1/incidents/${id}/postmortem`, { root_cause: rootCause ?? pm.data?.root_cause ?? "", impact: impact ?? pm.data?.impact ?? "" });
      setSaved(true);
      pm.reload();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : errorMessage(e));
    }
  }

  return (
    <Card title="Postmortem">
      {error && <ErrorBox message={error} />}
      {pm.loading && <Loading />}
      {missing && (
        <>
          <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">No postmortem yet.</p>
          {canWrite && <Button onClick={() => void generate()}>Generate draft</Button>}
        </>
      )}
      {pm.data && (
        <div className="space-y-3">
          <TextArea label="Root cause" value={rootCause ?? pm.data.root_cause} onChange={(e) => setRootCause(e.target.value)} disabled={!canWrite} />
          <TextArea label="Impact" value={impact ?? pm.data.impact} onChange={(e) => setImpact(e.target.value)} disabled={!canWrite} />
          {canWrite && (
            <div className="flex gap-2">
              <Button onClick={() => void save()}>Save</Button>
              <Button variant="secondary" onClick={() => void generate()}>
                Refresh draft
              </Button>
            </div>
          )}
          {saved && <Notice tone="green">Saved.</Notice>}
          <details>
            <summary className="cursor-pointer text-sm font-medium">Markdown draft</summary>
            <pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded bg-slate-100 p-2 text-xs dark:bg-slate-800">{pm.data.draft}</pre>
          </details>
        </div>
      )}
    </Card>
  );
}
