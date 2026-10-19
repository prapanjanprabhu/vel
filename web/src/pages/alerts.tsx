import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, Notice, PageHeader, Select, Table, severityTone, td } from "@/components/ui";
import { del, errorMessage, post } from "@/lib/api";
import { buildChannelConfig, emptyChannelFields, type ChannelFields } from "@/lib/channels";
import { formatTime } from "@/lib/format";
import { useDialogs } from "@/components/dialogs";
import { useSession } from "@/lib/session";
import type { AlertRoute, Channel, Delivery, EscalationPolicy, Monitor, Severity } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

export default function Alerts() {
  const { can } = useSession();
  const { confirm } = useDialogs();
  const channels = useQuery<{ channels: Channel[] }>("/v1/alert-channels", 20000);
  const routes = useQuery<{ routes: AlertRoute[] }>("/v1/alert-routes");
  const policies = useQuery<{ policies: EscalationPolicy[] }>("/v1/escalation-policies");
  const monitors = useQuery<{ monitors: Monitor[] }>("/v1/monitors?limit=100");
  const [status, setStatus] = useState("");
  const deliveries = useQuery<{ deliveries: Delivery[] }>(`/v1/notification-deliveries?limit=30${status ? `&status=${status}` : ""}`, 15000);
  const [error, setError] = useState("");
  const [secret, setSecret] = useState("");

  const channelName = (id: string | null) => channels.data?.channels.find((c) => c.id === id)?.name ?? "(deleted)";
  const policyName = (id: string | null) => policies.data?.policies.find((p) => p.id === id)?.name ?? "(deleted)";
  const monitorName = (id: string | null) => (id ? (monitors.data?.monitors.find((m) => m.id === id)?.name ?? "(deleted)") : "All monitors");

  async function run(fn: () => Promise<unknown>, then?: () => void) {
    setError("");
    try {
      await fn();
      then?.();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <AppShell title="Alerts">
      <PageHeader title="Alerts" subtitle="Channels receive notifications; routes decide which incidents go where. A team without routes gets no alerts." />
      {error && <ErrorBox message={error} />}
      {secret && (
        <div className="mb-4">
          <Notice tone="green">
            <p className="font-medium">Webhook signing secret (shown once):</p>
            <p className="mt-1 break-all font-mono text-xs">{secret}</p>
            <Button variant="secondary" className="mt-2" onClick={() => setSecret("")}>
              I have saved it
            </Button>
          </Notice>
        </div>
      )}

      <Card title="Channels" className="mb-4">
        {channels.error && <ErrorBox message={channels.error} onRetry={channels.reload} />}
        {channels.loading && <Loading />}
        {channels.data &&
          (channels.data.channels.length === 0 ? (
            <Empty>No channels yet.</Empty>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {channels.data.channels.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <div>
                    <p className="text-sm font-medium">
                      {c.name} <Badge>{c.kind}</Badge> {c.verified ? <Badge tone="green">verified</Badge> : <Badge tone="amber">not verified</Badge>}
                    </p>
                    <p className="text-xs text-slate-500">{c.summary}</p>
                    {!c.verified && c.kind === "email" && can("member") && <VerifyEmail id={c.id} onDone={channels.reload} />}
                  </div>
                  {can("member") && (
                    <div className="flex gap-2">
                      <Button variant="secondary" disabled={!c.verified} onClick={() => void run(() => post(`/v1/alert-channels/${c.id}/test`))}>
                        Send test
                      </Button>
                      <Button
                        variant="danger"
                        onClick={() => {
                          void confirm({ title: `Delete channel "${c.name}"?`, description: "Alert routes that use it stop notifying.", confirmLabel: "Delete", danger: true }).then((ok) => {
                            if (ok) void run(() => del(`/v1/alert-channels/${c.id}`), channels.reload);
                          });
                        }}
                      >
                        Delete
                      </Button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          ))}
        {can("member") && <ChannelForm onCreated={(c) => {
            if (c.signing_secret) setSecret(c.signing_secret);
            channels.reload();
          }}
        />}
      </Card>

      <Card title="Routes" className="mb-4">
        {routes.data &&
          (routes.data.routes.length === 0 ? (
            <Empty>No routes. Create one so incidents notify someone.</Empty>
          ) : (
            <Table headers={["Monitor", "Severity", "Notify", ""]}>
              {routes.data.routes.map((r) => (
                <tr key={r.id}>
                  <td className={td}>{monitorName(r.monitor_id)}</td>
                  <td className={td}>
                    <Badge tone={severityTone(r.min_severity)}>{r.min_severity}+</Badge>
                  </td>
                  <td className={td}>{r.policy_id ? `Policy: ${policyName(r.policy_id)}` : `Channel: ${channelName(r.channel_id)}`}</td>
                  <td className={td}>
                    {can("member") && (
                      <Button variant="secondary" onClick={() => void run(() => del(`/v1/alert-routes/${r.id}`), routes.reload)}>
                        Remove
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          ))}
        {can("member") && <RouteForm channels={channels.data?.channels ?? []} policies={policies.data?.policies ?? []} monitors={monitors.data?.monitors ?? []} onCreated={routes.reload} />}
      </Card>

      <Card
        title="Delivery log"
        actions={
          <select aria-label="Filter deliveries" className="rounded border border-slate-300 bg-white px-1 text-sm dark:border-slate-700 dark:bg-slate-900" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All</option>
            <option value="pending">Pending</option>
            <option value="sent">Sent</option>
            <option value="failed">Failed</option>
            <option value="suppressed">Suppressed</option>
          </select>
        }
      >
        {deliveries.error && <ErrorBox message={deliveries.error} onRetry={deliveries.reload} />}
        {deliveries.data &&
          (deliveries.data.deliveries.length === 0 ? (
            <Empty>No deliveries.</Empty>
          ) : (
            <Table headers={["When", "Channel", "Event", "Status", "Attempts", "Error"]}>
              {deliveries.data.deliveries.map((d) => (
                <tr key={d.id}>
                  <td className={td}>{formatTime(d.created_at)}</td>
                  <td className={td}>{channelName(d.channel_id)}</td>
                  <td className={td}>{d.kind}</td>
                  <td className={td}>
                    <Badge tone={d.status === "sent" ? "green" : d.status === "failed" ? "red" : "slate"}>{d.status}</Badge>
                  </td>
                  <td className={td}>{d.attempts}</td>
                  <td className={td}>{d.last_error ?? ""}</td>
                </tr>
              ))}
            </Table>
          ))}
      </Card>
    </AppShell>
  );
}

function VerifyEmail({ id, onDone }: { id: string; onDone: () => void }) {
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");

  async function verify(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await post(`/v1/alert-channels/${id}/verify`, { code: code.trim() });
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function resend() {
    setError("");
    setMsg("");
    try {
      await post(`/v1/alert-channels/${id}/verify/resend`);
      setMsg("A new code is on its way.");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <form onSubmit={verify} className="mt-2 flex flex-wrap items-end gap-2" aria-label="Verify email channel">
      <Field label="Verification code" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" required />
      <Button type="submit">Verify</Button>
      <Button variant="secondary" onClick={() => void resend()}>
        Resend code
      </Button>
      {msg && <span className="text-xs text-slate-600">{msg}</span>}
      {error && <span className="text-xs text-red-700">{error}</span>}
    </form>
  );
}

function ChannelForm({ onCreated }: { onCreated: (c: Channel) => void }) {
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<Channel["kind"]>("email");
  const [name, setName] = useState("");
  const [fields, setFields] = useState<ChannelFields>(emptyChannelFields);
  const [error, setError] = useState("");

  const set = (k: keyof ChannelFields) => (e: { target: { value: string } }) => setFields((f) => ({ ...f, [k]: e.target.value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    const built = buildChannelConfig(kind, fields);
    if (built.error) {
      setError(built.error);
      return;
    }
    setError("");
    try {
      const c = await post<Channel>("/v1/alert-channels", { name: name.trim(), kind, config: built.config });
      setFields(emptyChannelFields);
      setName("");
      setOpen(false);
      onCreated(c);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  if (!open)
    return (
      <Button variant="secondary" className="mt-3" onClick={() => setOpen(true)}>
        Add channel
      </Button>
    );

  return (
    <form onSubmit={submit} className="mt-4 space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800" aria-label="New channel">
      {error && <ErrorBox message={error} />}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
        <Select label="Kind" value={kind} onChange={(e) => setKind(e.target.value as Channel["kind"])}>
          <option value="email">Email</option>
          <option value="telegram">Telegram</option>
          <option value="slack">Slack</option>
          <option value="webhook">Signed webhook</option>
        </Select>
      </div>
      {kind === "email" && <Field label="Send to" type="email" value={fields.to} onChange={set("to")} hint="We email a code to verify this address before alerts are sent." required />}
      {kind === "telegram" && (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Bot token" type="password" value={fields.botToken} onChange={set("botToken")} autoComplete="off" required />
          <Field label="Chat id" value={fields.chatId} onChange={set("chatId")} placeholder="-100123 or @channel" required />
        </div>
      )}
      {kind === "slack" && <Field label="Incoming webhook URL" type="password" value={fields.webhookUrl} onChange={set("webhookUrl")} autoComplete="off" required />}
      {kind === "webhook" && (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="URL" value={fields.url} onChange={set("url")} required />
          <Field label="Signing secret (optional)" type="password" value={fields.secret} onChange={set("secret")} autoComplete="off" hint="Leave empty to generate one; it is shown once." />
        </div>
      )}
      <div className="flex gap-2">
        <Button type="submit">Create channel</Button>
        <Button variant="secondary" onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function RouteForm({ channels, policies, monitors, onCreated }: { channels: Channel[]; policies: EscalationPolicy[]; monitors: Monitor[]; onCreated: () => void }) {
  const [target, setTarget] = useState("");
  const [monitor, setMonitor] = useState("");
  const [sev, setSev] = useState<Severity>("minor");
  const [error, setError] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!target) {
      setError("Choose where to send alerts.");
      return;
    }
    setError("");
    const [kind, id] = target.split(":");
    try {
      await post("/v1/alert-routes", { [kind === "policy" ? "policy_id" : "channel_id"]: id, monitor_id: monitor || undefined, min_severity: sev });
      setTarget("");
      onCreated();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <form onSubmit={submit} className="mt-4 grid items-end gap-2 border-t border-slate-200 pt-4 sm:grid-cols-4 dark:border-slate-800" aria-label="New route">
      {error && (
        <div className="sm:col-span-4">
          <ErrorBox message={error} />
        </div>
      )}
      <Select label="Notify" value={target} onChange={(e) => setTarget(e.target.value)}>
        <option value="">Choose…</option>
        {channels
          .filter((c) => c.verified)
          .map((c) => (
            <option key={c.id} value={`channel:${c.id}`}>
              Channel: {c.name}
            </option>
          ))}
        {policies.map((p) => (
          <option key={p.id} value={`policy:${p.id}`}>
            Policy: {p.name}
          </option>
        ))}
      </Select>
      <Select label="For monitor" value={monitor} onChange={(e) => setMonitor(e.target.value)}>
        <option value="">All monitors</option>
        {monitors.map((m) => (
          <option key={m.id} value={m.id}>
            {m.name}
          </option>
        ))}
      </Select>
      <Select label="Minimum severity" value={sev} onChange={(e) => setSev(e.target.value as Severity)}>
        <option value="minor">Minor</option>
        <option value="major">Major</option>
        <option value="critical">Critical</option>
      </Select>
      <Button type="submit" variant="secondary">
        Add route
      </Button>
    </form>
  );
}
