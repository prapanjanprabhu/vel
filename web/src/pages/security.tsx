import * as Switch from "@radix-ui/react-switch";
import * as Tabs from "@radix-ui/react-tabs";
import { Globe2, Lock, Radar, ShieldCheck } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { AppShell } from "@/components/AppShell";
import { useDialogs } from "@/components/dialogs";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Empty, ErrorBox, Field, Notice, PageHeader, Select, Skeleton, Stat, Table, td, type Tone } from "@/components/ui";
import { del, errorMessage, patch, post, put } from "@/lib/api";
import { formatTime, relativeTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Channel, FindingStatus, SecurityDetail, SecurityDigest, SecurityDomain, SecurityFinding, SecurityRule, SecuritySettings } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

const sevTone = (s: string): Tone => (s === "high" ? "red" : s === "medium" ? "amber" : "blue");
const gradeTone = (g: string | null): Tone => (!g ? "slate" : g.startsWith("A") ? "green" : g === "B" || g === "C" ? "amber" : "red");
const scoreTone = (n: number | null): Tone => (n === null ? "slate" : n >= 80 ? "green" : n >= 50 ? "amber" : "red");

const CHECK_LABEL: Record<string, string> = {
  reverify: "Ownership re-check",
  dns: "DNS records",
  expiry: "Domain expiry",
  tls: "TLS certificate and protocols",
  headers: "Security headers",
  content: "Page content",
  ct: "Certificate Transparency",
  ports: "Port check",
};

const STATUS_ACTION: Record<FindingStatus, { label: string; verb: string }> = {
  acknowledged: { label: "Acknowledge", verb: "Acknowledge" },
  false_positive: { label: "False positive", verb: "Mark false positive" },
  resolved: { label: "Resolve", verb: "Resolve" },
  open: { label: "Reopen", verb: "Reopen" },
};

function Rules({ rules }: { rules: SecurityRule[] }) {
  if (rules.length === 0) return <p className="text-sm">Nothing to report. All rules passed.</p>;
  return (
    <ul className="space-y-2 text-sm">
      {rules.map((r) => (
        <li key={r.id}>
          <Badge tone={sevTone(r.severity)}>{r.severity}</Badge> {r.title}
          {r.points ? <span className="text-slate-500"> (−{r.points} points)</span> : null}
          {r.detail ? <span className="block text-xs text-slate-500">{r.detail}</span> : null}
        </li>
      ))}
    </ul>
  );
}

const tabCls =
  "rounded-lg px-3 py-1.5 text-sm font-medium text-slate-600 outline-none transition hover:bg-slate-500/10 data-[state=active]:bg-brand-500/12 data-[state=active]:text-brand-700 dark:text-slate-300 dark:data-[state=active]:text-brand-200";

function Toggle({ checked, onCheckedChange, label, disabled }: { checked: boolean; onCheckedChange: (v: boolean) => void; label: ReactNode; disabled?: boolean }) {
  return (
    <label className="flex items-center gap-3 text-sm">
      <Switch.Root
        checked={checked}
        disabled={disabled}
        onCheckedChange={onCheckedChange}
        className="relative h-6 w-11 shrink-0 rounded-full bg-slate-400/50 outline-none transition data-[state=checked]:bg-brand-gradient disabled:opacity-50"
      >
        <Switch.Thumb className="block size-5 translate-x-0.5 rounded-full bg-white shadow transition-transform data-[state=checked]:translate-x-[22px]" />
      </Switch.Root>
      {label}
    </label>
  );
}

export default function Security() {
  const { can } = useSession();
  const { ask, confirm } = useDialogs();
  const toast = useToast();
  const canWrite = can("member");
  const canManage = can("admin");
  const domains = useQuery<{ domains: SecurityDomain[] }>("/v1/security/domains", 30000);
  const [status, setStatus] = useState<string>("");
  const findings = useQuery<{ findings: SecurityFinding[] }>(`/v1/security/findings?status=${status}&limit=100`, 30000);
  const settings = useQuery<SecuritySettings>("/v1/security/settings");
  const channels = useQuery<{ channels: Channel[] }>(canManage ? "/v1/alert-channels" : null);
  const digests = useQuery<{ digests: SecurityDigest[] }>("/v1/security/digests");
  const [selected, setSelected] = useState<string | null>(null);
  const detail = useQuery<SecurityDetail>(selected ? `/v1/security/domains/${selected}` : null, 30000);
  const [error, setError] = useState("");
  const [host, setHost] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "http_file">("dns_txt");
  const [path, setPath] = useState("");
  const [mode, setMode] = useState<"static" | "dynamic">("static");
  const [draft, setDraft] = useState<SecuritySettings | null>(null);

  async function run(fn: () => Promise<unknown>, after?: () => void, ok?: string) {
    setError("");
    try {
      await fn();
      if (ok) toast.push({ title: ok });
      after?.();
    } catch (e) {
      setError(errorMessage(e));
    }
  }
  const reloadAll = () => {
    domains.reload();
    findings.reload();
    detail.reload();
  };

  async function add(e: FormEvent) {
    e.preventDefault();
    await run(
      async () => {
        const d = await post<SecurityDomain>("/v1/security/domains", { hostname: host.trim(), method });
        setHost("");
        setSelected(d.id);
      },
      domains.reload,
    );
  }

  async function triage(f: SecurityFinding, s: FindingStatus) {
    let note = "";
    if (s === "false_positive") {
      const r = await ask({
        title: "Mark as a false positive?",
        description: "It will not be raised again for this domain. Your team will see the note.",
        input: { label: "Why is this a false positive? (optional)", maxLength: 500 },
        confirmLabel: "Mark false positive",
      });
      if (!r.ok) return;
      note = r.value;
    }
    await run(() => post(`/v1/security/findings/${f.id}/status`, { status: s, note }), reloadAll);
  }

  const settingsValue = draft ?? settings.data ?? null;
  const list = domains.data?.domains ?? [];
  const verifiedCount = list.filter((d) => d.verified).length;
  const open = list.reduce((n, d) => n + d.open_findings, 0);
  const latest = digests.data?.digests[0];
  const d = detail.data;

  return (
    <AppShell title="Security">
      <PageHeader title="Security watch" subtitle="Checks for domains you own: DNS changes, domain expiry, TLS, security headers, new certificates and unexpected content changes." />
      <Notice>
        Only domains you prove you own are checked. DNS, domain expiry and certificate-log lookups are passive and never contact your server. TLS, header and page checks send ordinary requests to your site. The port check is off unless an admin turns it on. This is a set of documented checks, not a complete security audit.
      </Notice>
      {error && (
        <div className="mt-3">
          <ErrorBox message={error} />
        </div>
      )}

      {list.length > 0 && (
        <div className="mt-6 grid gap-4 sm:grid-cols-3" aria-label="Summary">
          <Stat label="Domains" value={list.length} tone="blue" icon={<Globe2 className="size-4" aria-hidden="true" />} note={`${verifiedCount} verified`} />
          <Stat label="Open findings" value={open} tone={open > 0 ? "amber" : "green"} icon={<Radar className="size-4" aria-hidden="true" />} note={open > 0 ? "triage below" : "nothing needs attention"} />
          <Stat label="Unverified" value={list.length - verifiedCount} tone={list.length - verifiedCount > 0 ? "amber" : "slate"} icon={<Lock className="size-4" aria-hidden="true" />} note="not scanned until proven" />
        </div>
      )}

      <Card title="Domains" className="mt-6">
        {domains.error && <ErrorBox message={domains.error} onRetry={domains.reload} />}
        {domains.loading && (
          <div className="space-y-2" role="status" aria-label="Loading domains">
            <Skeleton className="h-10" />
            <Skeleton className="h-10" />
          </div>
        )}
        {domains.data && list.length === 0 && <Empty>No domains yet. Add one below and publish the verification record.</Empty>}
        {domains.data && list.length > 0 && (
          <Table headers={["Domain", "Ownership", "TLS", "Headers", "Registration expires", "Open findings", ""]}>
            {list.map((x) => (
              <tr key={x.id}>
                <td className={`${td} break-all font-medium`}>{x.hostname}</td>
                <td className={td}>{x.verified ? <Badge tone="green" dot>verified</Badge> : <Badge tone="amber" dot>needs verification</Badge>}</td>
                <td className={td}>{x.tls_grade ? <Badge tone={gradeTone(x.tls_grade)}>{x.tls_grade}</Badge> : "–"}</td>
                <td className={td}>{x.header_score !== null ? <Badge tone={scoreTone(x.header_score)}>{x.header_score}/100</Badge> : "–"}</td>
                <td className={td}>{x.domain_expires_at ? formatTime(x.domain_expires_at) : "–"}</td>
                <td className={td}>{x.open_findings}</td>
                <td className={`${td} space-x-2 whitespace-nowrap`}>
                  <Button variant="secondary" onClick={() => setSelected(selected === x.id ? null : x.id)} aria-label={`Details for ${x.hostname}`}>
                    {selected === x.id ? "Hide" : "Details"}
                  </Button>
                  {canManage && !x.verified && (
                    <Button onClick={() => void run(() => post(`/v1/security/domains/${x.id}/verify`), reloadAll, `${x.hostname} is verified`)} aria-label={`Verify ${x.hostname}`}>
                      Verify
                    </Button>
                  )}
                  {canWrite && x.verified && (
                    <Button variant="secondary" onClick={() => void run(() => post(`/v1/security/domains/${x.id}/scan`), reloadAll, "Scan scheduled")} aria-label={`Scan ${x.hostname} now`}>
                      Scan now
                    </Button>
                  )}
                  {canManage && (
                    <Button
                      variant="ghost"
                      aria-label={`Remove ${x.hostname}`}
                      onClick={() =>
                        void confirm({ title: `Stop watching ${x.hostname}?`, description: "Its findings and history are deleted.", confirmLabel: "Remove domain", danger: true }).then((ok) => {
                          if (ok)
                            void run(
                              () => del(`/v1/security/domains/${x.id}`),
                              () => {
                                if (selected === x.id) setSelected(null);
                                reloadAll();
                              },
                            );
                        })
                      }
                    >
                      Remove
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
        {canManage && (
          <form onSubmit={add} className="mt-5 grid gap-3 border-t border-slate-500/15 pt-5 sm:grid-cols-[1fr_auto_auto]" aria-label="Add domain">
            <Field label="Domain" value={host} onChange={(e) => setHost(e.target.value)} placeholder="www.example.com" required maxLength={253} hint="A name you control. IP addresses and internal names are refused." />
            <Select label="Prove ownership with" value={method} onChange={(e) => setMethod(e.target.value as "dns_txt" | "http_file")}>
              <option value="dns_txt">A DNS TXT record</option>
              <option value="http_file">A file on the site</option>
            </Select>
            <div className="self-end">
              <Button type="submit">Add domain</Button>
            </div>
          </form>
        )}
      </Card>

      {selected && detail.error && (
        <div className="mt-4">
          <ErrorBox message={detail.error} onRetry={detail.reload} />
        </div>
      )}
      {selected && d && (
        <Card title={`${d.domain.hostname}: details`} className="mt-4">
          {!d.domain.verified && d.domain.verification && (
            <Notice tone="amber">
              <p className="font-medium">Prove you own this domain, then press Verify.</p>
              {d.domain.verification.method === "dns_txt" ? (
                <p className="mt-1 text-sm">
                  Create a <strong>TXT</strong> record named <code className="break-all">{d.domain.verification.name}</code> with the value <code className="break-all">{d.domain.verification.value}</code>.
                </p>
              ) : (
                <p className="mt-1 text-sm">
                  Serve <code className="break-all">https://{d.domain.hostname}{d.domain.verification.path}</code> containing exactly <code className="break-all">{d.domain.verification.value}</code>.
                </p>
              )}
              <p className="mt-1 text-xs">Nothing is scanned until this succeeds. Keep the record in place: ownership is re-checked daily.</p>
            </Notice>
          )}
          {d.domain.verified && (
            <Tabs.Root defaultValue="overview">
              <Tabs.List aria-label="Domain sections" className="mb-5 flex flex-wrap gap-1 border-b border-slate-500/15 pb-3">
                <Tabs.Trigger value="overview" className={tabCls}>Overview</Tabs.Trigger>
                <Tabs.Trigger value="dns" className={tabCls}>DNS and certificates</Tabs.Trigger>
                <Tabs.Trigger value="pages" className={tabCls}>Watched pages</Tabs.Trigger>
                {canManage && <Tabs.Trigger value="ports" className={tabCls}>Port check</Tabs.Trigger>}
                <Tabs.Trigger value="status" className={tabCls}>Check status</Tabs.Trigger>
              </Tabs.List>

              <Tabs.Content value="overview" className="grid gap-6 outline-none md:grid-cols-2">
                <section aria-label="TLS">
                  <h3 className="mb-2 flex items-center gap-2 font-semibold">
                    <ShieldCheck className="size-4 text-brand-500" aria-hidden="true" /> TLS {d.tls && <Badge tone={gradeTone(d.tls.grade)}>{d.tls.grade}</Badge>}
                  </h3>
                  {d.tls ? <Rules rules={d.tls.details.rules} /> : <p className="text-sm text-slate-500">Not checked yet.</p>}
                </section>
                <section aria-label="Security headers">
                  <h3 className="mb-2 flex items-center gap-2 font-semibold">
                    <Lock className="size-4 text-brand-500" aria-hidden="true" /> Security headers {d.headers && <Badge tone={scoreTone(d.headers.score)}>{d.headers.score}/100</Badge>}
                  </h3>
                  {d.headers ? <Rules rules={d.headers.details.rules} /> : <p className="text-sm text-slate-500">Not checked yet.</p>}
                </section>
              </Tabs.Content>

              <Tabs.Content value="dns" className="grid gap-6 outline-none md:grid-cols-2">
                <section aria-label="DNS records">
                  <h3 className="mb-2 font-semibold">DNS records</h3>
                  {d.dns ? (
                    <dl className="text-sm">
                      {Object.entries(d.dns.records).map(([type, vals]) => (
                        <div key={type} className="flex gap-2 py-0.5">
                          <dt className="w-14 font-mono text-slate-500">{type}</dt>
                          <dd className="break-all">{vals.length ? vals.join(", ") : "–"}</dd>
                        </div>
                      ))}
                    </dl>
                  ) : (
                    <p className="text-sm text-slate-500">Not checked yet.</p>
                  )}
                  {canManage && (
                    <div className="mt-3 flex flex-wrap gap-3 text-sm">
                      {["A", "AAAA", "CNAME", "MX", "NS", "TXT"].map((t) => (
                        <label key={t} className="flex items-center gap-1">
                          <input
                            type="checkbox"
                            checked={d.domain.dns_record_types.includes(t)}
                            onChange={(e) => {
                              const next = e.target.checked ? [...d.domain.dns_record_types, t] : d.domain.dns_record_types.filter((x) => x !== t);
                              void run(() => patch(`/v1/security/domains/${selected}`, { dns_record_types: next }), detail.reload);
                            }}
                          />
                          {t}
                        </label>
                      ))}
                    </div>
                  )}
                </section>
                <section aria-label="Certificates">
                  <h3 className="mb-2 font-semibold">Certificates seen in public logs</h3>
                  {d.certificates.length === 0 ? (
                    <p className="text-sm text-slate-500">None yet.</p>
                  ) : (
                    <ul className="space-y-1.5 text-sm">
                      {d.certificates.slice(0, 6).map((c) => (
                        <li key={c.serial} className="break-all">
                          {c.issuer} <span className="text-slate-500">{c.not_before ? formatTime(c.not_before) : ""}</span> {!c.baseline && <Badge tone="amber">new</Badge>}
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </Tabs.Content>

              <Tabs.Content value="pages" className="outline-none">
                <section aria-label="Watched pages">
                  <p className="mb-3 text-xs text-slate-500">With no pages listed, the home page is watched in dynamic mode. Static: any change is reported. Dynamic: only signs of tampering (new external scripts, defacement wording, a page that shrinks a lot).</p>
                  <ul className="mb-3 space-y-1.5 text-sm">
                    {d.urls.map((u) => (
                      <li key={u.id} className="flex items-center gap-2">
                        <code>{u.path}</code> <Badge>{u.mode}</Badge> {u.status ? <span className="text-slate-500">HTTP {u.status}</span> : null}
                        {canWrite && (
                          <Button variant="ghost" onClick={() => void run(() => del(`/v1/security/domains/${selected}/urls/${u.id}`), detail.reload)} aria-label={`Stop watching ${u.path}`}>
                            Remove
                          </Button>
                        )}
                      </li>
                    ))}
                  </ul>
                  {canWrite && (
                    <form
                      className="flex flex-wrap items-end gap-2"
                      aria-label="Watch a page"
                      onSubmit={(e) => {
                        e.preventDefault();
                        void run(
                          () => post(`/v1/security/domains/${selected}/urls`, { path: path.trim(), mode }),
                          () => {
                            setPath("");
                            detail.reload();
                          },
                        );
                      }}
                    >
                      <Field label="Path" value={path} onChange={(e) => setPath(e.target.value)} placeholder="/app.js" required maxLength={200} />
                      <Select label="Mode" value={mode} onChange={(e) => setMode(e.target.value as "static" | "dynamic")}>
                        <option value="static">Static</option>
                        <option value="dynamic">Dynamic</option>
                      </Select>
                      <Button type="submit">Watch</Button>
                    </form>
                  )}
                </section>
              </Tabs.Content>

              {canManage && (
                <Tabs.Content value="ports" className="outline-none">
                  <section aria-label="Port check">
                    <p className="mb-3 text-sm">
                      Once a day Vel tries a TCP connection to about 20 well-known ports (databases, remote access, caches) on this domain&apos;s public addresses and reports ports that become reachable. It sends no data. Only enable it for a network you are authorised to test.
                    </p>
                    <Toggle
                      checked={d.domain.port_check_enabled}
                      label="Check for newly exposed ports"
                      onCheckedChange={(on) => {
                        if (!on) {
                          void run(() => patch(`/v1/security/domains/${selected}`, { port_check: false }), reloadAll);
                          return;
                        }
                        void confirm({
                          title: "Enable the port check?",
                          description: `Confirm you are authorised to test the network behind ${d.domain.hostname}.`,
                          confirmLabel: "I am authorised",
                        }).then((ok) => {
                          if (ok) void run(() => patch(`/v1/security/domains/${selected}`, { port_check: true }), reloadAll);
                        });
                      }}
                    />
                    {d.ports && <p className="mt-3 text-sm">Open now: {d.ports.open.length ? d.ports.open.join(", ") : "none of the checked ports"}.</p>}
                  </section>
                </Tabs.Content>
              )}

              <Tabs.Content value="status" className="outline-none">
                <section aria-label="Check status">
                  <Table headers={["Check", "Last run", "Result", "Next run"]}>
                    {d.schedule.map((s) => (
                      <tr key={s.check}>
                        <td className={td}>{CHECK_LABEL[s.check] ?? s.check}</td>
                        <td className={td}>{s.last_run_at ? relativeTime(s.last_run_at) : "never"}</td>
                        <td className={td}>
                          {s.last_ok === null ? "–" : s.last_ok ? <Badge tone="green">ok</Badge> : <Badge tone="red">failed</Badge>} {s.last_error && <span className="text-xs text-slate-500">{s.last_error}</span>}
                        </td>
                        <td className={td}>{formatTime(s.next_run_at)}</td>
                      </tr>
                    ))}
                  </Table>
                </section>
              </Tabs.Content>
            </Tabs.Root>
          )}
        </Card>
      )}

      <Card
        title="Findings"
        className="mt-6"
        actions={
          <Select label="Show" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Open and acknowledged</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False positives</option>
            <option value="all">All</option>
          </Select>
        }
      >
        {findings.error && <ErrorBox message={findings.error} onRetry={findings.reload} />}
        {findings.loading && <Skeleton className="h-24" />}
        {findings.data && findings.data.findings.length === 0 && <Empty>{verifiedCount === 0 ? "Verify a domain to start collecting findings." : "No findings. Nothing needs attention."}</Empty>}
        {findings.data && findings.data.findings.length > 0 && (
          <Table headers={["Severity", "Finding", "Domain", "Last seen", "Status", ""]}>
            {findings.data.findings.map((f) => (
              <tr key={f.id}>
                <td className={td}>
                  <Badge tone={sevTone(f.severity)} dot>
                    {f.severity}
                  </Badge>
                </td>
                <td className={td}>
                  {f.title}
                  {f.evidence.detail && <span className="block text-xs text-slate-500">{f.evidence.detail}</span>}
                  <span className="block text-xs text-slate-500">
                    {f.source}: <code>{f.rule}</code>
                    {f.status_note ? ` · note: ${f.status_note}` : ""}
                  </span>
                </td>
                <td className={`${td} break-all`}>{f.hostname}</td>
                <td className={td}>{relativeTime(f.last_seen_at)}</td>
                <td className={td}>
                  <Badge tone={f.status === "open" ? "red" : f.status === "acknowledged" ? "amber" : "slate"}>{f.status.replace("_", " ")}</Badge>
                </td>
                <td className={`${td} space-x-1 whitespace-nowrap`}>
                  {canWrite &&
                    (["acknowledged", "false_positive", "resolved", "open"] as FindingStatus[])
                      .filter((s) => s !== f.status)
                      .map((s) => (
                        <Button key={s} variant="secondary" aria-label={`${STATUS_ACTION[s].verb}: ${f.title}`} onClick={() => void triage(f, s)}>
                          {STATUS_ACTION[s].label}
                        </Button>
                      ))}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Card>

      <Card title="Notifications and weekly digest" className="mt-6">
        {settings.error && <ErrorBox message={settings.error} onRetry={settings.reload} />}
        {settingsValue && (
          <form
            className="space-y-4"
            aria-label="Security notifications"
            onSubmit={(e) => {
              e.preventDefault();
              void run(
                () => put("/v1/security/settings", settingsValue),
                () => {
                  setDraft(null);
                  settings.reload();
                },
                "Notification settings saved",
              );
            }}
          >
            <Select label="Notify me about findings of at least" value={settingsValue.min_severity} disabled={!canManage} onChange={(e) => setDraft({ ...settingsValue, min_severity: e.target.value as SecuritySettings["min_severity"] })}>
              <option value="low">Low severity</option>
              <option value="medium">Medium severity</option>
              <option value="high">High severity only</option>
            </Select>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" disabled={!canManage} checked={settingsValue.digest_enabled} onChange={(e) => setDraft({ ...settingsValue, digest_enabled: e.target.checked })} />
              Send a weekly security digest (Mondays, UTC)
            </label>
            <fieldset disabled={!canManage}>
              <legend className="mb-1 text-sm font-medium">Send to these channels (set up channels under Alerts)</legend>
              {(channels.data?.channels ?? []).length === 0 && <p className="text-sm text-slate-500">{canManage ? "No channels yet." : "Only admins can choose channels."}</p>}
              <div className="flex flex-wrap gap-x-4 gap-y-1">
                {(channels.data?.channels ?? []).map((c) => (
                  <label key={c.id} className="flex items-center gap-1 text-sm">
                    <input
                      type="checkbox"
                      checked={settingsValue.channel_ids.includes(c.id)}
                      onChange={() => setDraft({ ...settingsValue, channel_ids: settingsValue.channel_ids.includes(c.id) ? settingsValue.channel_ids.filter((x) => x !== c.id) : [...settingsValue.channel_ids, c.id] })}
                    />
                    {c.name} {!c.verified && <Badge tone="amber">unverified</Badge>}
                  </label>
                ))}
              </div>
            </fieldset>
            {canManage && <Button type="submit">Save</Button>}
          </form>
        )}
        {latest && (
          <div className="mt-5 border-t border-slate-500/15 pt-4">
            <h3 className="mb-1 font-semibold">Latest digest: week of {latest.period_start}</h3>
            <pre className="whitespace-pre-wrap font-sans text-sm text-slate-700 dark:text-slate-300">{latest.body.summary}</pre>
          </div>
        )}
      </Card>
    </AppShell>
  );
}
