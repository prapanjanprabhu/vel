import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, Notice, PageHeader, Select, TextArea } from "@/components/ui";
import { del, errorMessage, post, put } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { useDialogs } from "@/components/dialogs";
import { useSession } from "@/lib/session";
import { toDrafts, validatePage, type ComponentDraft } from "@/lib/statuspage";
import type { Incident, Monitor, PublicUpdate, StatusDomain, StatusPage } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

export default function StatusPages() {
  const { can } = useSession();
  const pages = useQuery<{ status_pages: StatusPage[] }>("/v1/status-pages", 30000);
  const monitors = useQuery<{ monitors: Monitor[] }>("/v1/monitors?limit=100");
  const [editing, setEditing] = useState<StatusPage | "new" | null>(null);

  return (
    <AppShell title="Status pages">
      <PageHeader
        title="Status pages"
        subtitle="Public pages show only the components you list, under the names you choose. Nothing from an internal incident is published unless you write it."
        actions={can("member") && !editing && <Button onClick={() => setEditing("new")}>New page</Button>}
      />
      {pages.error && <ErrorBox message={pages.error} onRetry={pages.reload} />}
      {pages.loading && <Loading />}
      {editing && (
        <Card title={editing === "new" ? "New status page" : `Edit ${editing.title}`} className="mb-4">
          <PageForm
            key={editing === "new" ? "new" : editing.id}
            existing={editing === "new" ? undefined : editing}
            monitors={monitors.data?.monitors ?? []}
            onCancel={() => setEditing(null)}
            onDone={() => {
              setEditing(null);
              pages.reload();
            }}
          />
        </Card>
      )}
      {pages.data && pages.data.status_pages.length === 0 && !editing && (
        <Card>
          <Empty>No status pages yet.</Empty>
        </Card>
      )}
      <div className="space-y-4">
        {pages.data?.status_pages.map((p) => (
          <PageCard key={p.id} page={p} canWrite={can("member")} onEdit={() => setEditing(p)} onChange={pages.reload} />
        ))}
      </div>
    </AppShell>
  );
}

function PageForm({ existing, monitors, onDone, onCancel }: { existing?: StatusPage; monitors: Monitor[]; onDone: () => void; onCancel: () => void }) {
  const [slug, setSlug] = useState("");
  const [title, setTitle] = useState(existing?.title ?? "");
  const [isPublic, setIsPublic] = useState(existing?.is_public ?? true);
  const [comps, setComps] = useState<ComponentDraft[]>(existing ? toDrafts(existing.components) : []);
  const [error, setError] = useState("");

  const update = (i: number, patch: Partial<ComponentDraft>) => setComps((cur) => cur.map((c, j) => (j === i ? { ...c, ...patch } : c)));

  async function submit(e: FormEvent) {
    e.preventDefault();
    const problem = validatePage(existing ? null : slug, title, comps);
    if (problem) {
      setError(problem);
      return;
    }
    setError("");
    try {
      const body = { title: title.trim(), is_public: isPublic, components: comps.map((c) => ({ monitor_id: c.monitor_id, display_name: c.display_name.trim() })) };
      if (existing) await put(`/v1/status-pages/${existing.id}`, body);
      else await post("/v1/status-pages", { ...body, slug });
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3" aria-label="Status page">
      {error && <ErrorBox message={error} />}
      {!existing && <Field label="Address" value={slug} onChange={(e) => setSlug(e.target.value.toLowerCase())} hint="Lower-case letters, digits and hyphens. It cannot be changed later." required maxLength={40} />}
      <Field label="Title" value={title} onChange={(e) => setTitle(e.target.value)} required maxLength={200} />
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={isPublic} onChange={(e) => setIsPublic(e.target.checked)} />
        Public (a private page serves nothing to visitors)
      </label>
      <h3 className="text-sm font-semibold">Components</h3>
      {comps.map((c, i) => (
        <div key={i} className="grid items-end gap-2 sm:grid-cols-3">
          <Select label={`Monitor ${i + 1}`} value={c.monitor_id} onChange={(e) => update(i, { monitor_id: e.target.value, display_name: c.display_name || monitors.find((m) => m.id === e.target.value)?.name || "" })}>
            <option value="">Choose…</option>
            {monitors.map((m) => (
              <option key={m.id} value={m.id}>
                {m.name}
              </option>
            ))}
          </Select>
          <Field label="Public name" value={c.display_name} onChange={(e) => update(i, { display_name: e.target.value })} maxLength={200} />
          <Button variant="secondary" onClick={() => setComps((cur) => cur.filter((_, j) => j !== i))}>
            Remove
          </Button>
        </div>
      ))}
      <div className="flex gap-2">
        <Button variant="secondary" onClick={() => setComps((cur) => [...cur, { monitor_id: "", display_name: "" }])} disabled={comps.length >= 50}>
          Add component
        </Button>
        <Button type="submit">Save page</Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function PageCard({ page, canWrite, onEdit, onChange }: { page: StatusPage; canWrite: boolean; onEdit: () => void; onChange: () => void }) {
  const { confirm } = useDialogs();
  const [error, setError] = useState("");
  const [host, setHost] = useState("");
  const [showUpdates, setShowUpdates] = useState(false);

  async function run(fn: () => Promise<unknown>) {
    setError("");
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <Card
      title={page.title}
      actions={
        canWrite && (
          <div className="flex gap-2">
            <Button variant="secondary" onClick={onEdit}>
              Edit
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                void confirm({ title: `Delete "${page.title}"?`, description: "The page goes offline and its public updates are deleted.", confirmLabel: "Delete page", danger: true }).then((ok) => {
                  if (ok) void run(() => del(`/v1/status-pages/${page.id}`));
                });
              }}
            >
              Delete
            </Button>
          </div>
        )
      }
    >
      {error && <ErrorBox message={error} />}
      <p className="text-sm">
        Address: <code>/{page.slug}</code> on your status host {page.is_public ? <Badge tone="green">public</Badge> : <Badge tone="amber">private</Badge>}
      </p>
      <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{page.components.length === 0 ? "No components." : page.components.map((c) => c.display_name).join(" · ")}</p>

      <h3 className="mb-1 mt-4 text-sm font-semibold">Custom domains</h3>
      {page.domains.length === 0 && <p className="text-sm text-slate-500">None.</p>}
      <ul className="space-y-3">
        {page.domains.map((d) => (
          <DomainRow key={d.id} pageId={page.id} domain={d} canWrite={canWrite} onChange={onChange} />
        ))}
      </ul>
      {canWrite && (
        <form
          className="mt-3 flex items-end gap-2"
          aria-label={`Add domain to ${page.title}`}
          onSubmit={(e) => {
            e.preventDefault();
            void run(async () => {
              await post(`/v1/status-pages/${page.id}/domains`, { hostname: host.trim() });
              setHost("");
            });
          }}
        >
          <Field label="Hostname" value={host} onChange={(e) => setHost(e.target.value)} placeholder="status.example.com" />
          <Button type="submit" variant="secondary" disabled={!host.trim()}>
            Add domain
          </Button>
        </form>
      )}

      <div className="mt-4">
        <Button variant="secondary" onClick={() => setShowUpdates((v) => !v)} aria-expanded={showUpdates}>
          {showUpdates ? "Hide public updates" : "Public updates"}
        </Button>
        {showUpdates && <Updates page={page} canWrite={canWrite} />}
      </div>
    </Card>
  );
}

function DomainRow({ pageId, domain: d, canWrite, onChange }: { pageId: string; domain: StatusDomain; canWrite: boolean; onChange: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function verify() {
    setError("");
    setBusy(true);
    try {
      await post(`/v1/status-pages/${pageId}/domains/${d.id}/verify`);
      onChange();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <li className="text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span>
          {d.hostname} {d.verified ? <Badge tone="green">verified</Badge> : <Badge tone="amber">not verified</Badge>}
        </span>
        {canWrite && (
          <div className="flex gap-2">
            {!d.verified && (
              <Button variant="secondary" onClick={() => void verify()} disabled={busy}>
                Check DNS now
              </Button>
            )}
            <Button
              variant="secondary"
              onClick={() => {
                void (async () => {
                  try {
                    await del(`/v1/status-pages/${pageId}/domains/${d.id}`);
                    onChange();
                  } catch (e) {
                    setError(errorMessage(e));
                  }
                })();
              }}
            >
              Remove
            </Button>
          </div>
        )}
      </div>
      {!d.verified && d.verification && (
        <Notice>
          <p>
            Add this DNS record, then check again (DNS can take a few minutes). The domain serves nothing until it is verified, and a verified domain is re-checked daily.
          </p>
          <p className="mt-1 break-all font-mono text-xs">
            {d.verification.record_type} {d.verification.name} = {d.verification.value}
          </p>
          <p className="mt-1">Also point the domain at your status host with a CNAME so visitors reach the page.</p>
        </Notice>
      )}
      {error && <p className="mt-1 text-xs text-red-700">{error}</p>}
    </li>
  );
}

function Updates({ page, canWrite }: { page: StatusPage; canWrite: boolean }) {
  const updates = useQuery<{ updates: PublicUpdate[] }>(`/v1/status-pages/${page.id}/updates`);
  const incidents = useQuery<{ incidents: Incident[] }>("/v1/incidents?limit=50");
  const [incident, setIncident] = useState("");
  const [status, setStatus] = useState<PublicUpdate["status"]>("investigating");
  const [headline, setHeadline] = useState("");
  const [body, setBody] = useState("");
  const [error, setError] = useState("");

  async function publish(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (!incident || !body.trim()) {
      setError("Choose an incident and write the update.");
      return;
    }
    try {
      await post(`/v1/status-pages/${page.id}/incidents/${incident}/updates`, { status, headline: headline.trim() || undefined, body: body.trim() });
      setBody("");
      updates.reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="mt-3 space-y-3">
      {updates.error && <ErrorBox message={updates.error} onRetry={updates.reload} />}
      {updates.data && updates.data.updates.length === 0 && <p className="text-sm text-slate-500">Nothing published yet.</p>}
      <ul className="space-y-2 text-sm">
        {updates.data?.updates.map((u) => (
          <li key={u.id} className="border-l-2 border-slate-300 pl-3 dark:border-slate-700">
            <p className="text-xs text-slate-500">
              {formatTime(u.published_at)} · {u.status}
            </p>
            <p className="font-medium">{u.headline}</p>
            <p className="whitespace-pre-wrap">{u.body}</p>
          </li>
        ))}
      </ul>
      {canWrite && (
        <form onSubmit={publish} className="space-y-2 border-t border-slate-200 pt-3 dark:border-slate-800" aria-label="Publish update">
          <p className="text-xs text-slate-500">Updates are public the moment you publish, and cannot be edited. Write a correction as a new update. Do not paste internal notes.</p>
          {error && <ErrorBox message={error} />}
          <div className="grid gap-2 sm:grid-cols-2">
            <Select label="Incident" value={incident} onChange={(e) => setIncident(e.target.value)}>
              <option value="">Choose…</option>
              {incidents.data?.incidents.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.title} ({i.state})
                </option>
              ))}
            </Select>
            <Select label="Stage" value={status} onChange={(e) => setStatus(e.target.value as PublicUpdate["status"])}>
              <option value="investigating">Investigating</option>
              <option value="identified">Identified</option>
              <option value="monitoring">Monitoring</option>
              <option value="resolved">Resolved</option>
            </Select>
          </div>
          <Field label="Public headline" value={headline} onChange={(e) => setHeadline(e.target.value)} hint="Required for the first update about an incident; the internal title is never shown." maxLength={200} />
          <TextArea label="Update" value={body} onChange={(e) => setBody(e.target.value)} maxLength={5000} />
          <Button type="submit">Publish update</Button>
        </form>
      )}
    </div>
  );
}
