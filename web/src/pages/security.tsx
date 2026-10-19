import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, Notice, PageHeader, Select, Table, td, type Tone } from "@/components/ui";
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

function Rules({ rules }: { rules: SecurityRule[] }) {
  if (rules.length === 0) return <p className="text-sm">Nothing to report. All rules passed.</p>;
  return (
    <ul className="space-y-1 text-sm">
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

export default function Security() {
  const { can } = useSession();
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
  const [notice, setNotice] = useState("");
  const [host, setHost] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "http_file">("dns_txt");
  const [path, setPath] = useState("");
  const [mode, setMode] = useState<"static" | "dynamic">("static");
  const [draft, setDraft] = useState<SecuritySettings | null>(null);

  async function run(fn: () => Promise<unknown>, after?: () => void, ok?: string) {
    setError("");
    setNotice("");
    try {
      await fn();
      if (ok) setNotice(ok);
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

  const latest = digests.data?.digests[0];
  const settingsValue = draft ?? settings.data ?? null;
  const verifiedDomains = (domains.data?.domains ?? []).filter((d) => d.verified).length;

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
      {notice && (
        <div className="mt-3">
          <Notice tone="green">{notice}</Notice>
        </div>
      )}

      <Card title="Domains" className="mt-4">
        {domains.error && <ErrorBox message={domains.error} onRetry={domains.reload} />}
        {domains.loading && <Loading />}
        {domains.data && domains.data.domains.length === 0 && <Empty>No domains yet. Add one below and publish the verification record.</Empty>}
        {domains.data && domains.data.domains.length > 0 && (
          <Table headers={["Domain", "Ownership", "TLS", "Headers", "Registration expires", "Open findings", ""]}>
            {domains.data.domains.map((d) => (
              <tr key={d.id}>
                <td className={`${td} break-all font-medium`}>{d.hostname}</td>
                <td className={td}>{d.verified ? <Badge tone="green">verified</Badge> : <Badge tone="amber">needs verification</Badge>}</td>
                <td className={td}>{d.tls_grade ? <Badge tone={gradeTone(d.tls_grade)}>{d.tls_grade}</Badge> : "–"}</td>
                <td className={td}>{d.header_score !== null ? <Badge tone={scoreTone(d.header_score)}>{d.header_score}/100</Badge> : "–"}</td>
                <td className={td}>{d.domain_expires_at ? formatTime(d.domain_expires_at) : "–"}</td>
                <td className={td}>{d.open_findings}</td>
                <td className={`${td} space-x-2 whitespace-nowrap`}>
                  <Button variant="secondary" onClick={() => setSelected(selected === d.id ? null : d.id)} aria-label={`Details for ${d.hostname}`}>
                    {selected === d.id ? "Hide" : "Details"}
                  </Button>
                  {canManage && !d.verified && (
                    <Button onClick={() => void run(() => post(`/v1/security/domains/${d.id}/verify`), reloadAll, `${d.hostname} is verified.`)} aria-label={`Verify ${d.hostname}`}>
                      Verify
                    </Button>
                  )}
                  {canWrite && d.verified && (
                    <Button variant="secondary" onClick={() => void run(() => post(`/v1/security/domains/${d.id}/scan`), reloadAll, "Scan scheduled. Results appear within a minute or two.")} aria-label={`Scan ${d.hostname} now`}>
                      Scan now
                    </Button>
                  )}
                  {canManage && (
                    <Button
                      variant="secondary"
                      onClick={() => {
                        if (window.confirm(`Stop watching ${d.hostname}? Its findings and history are deleted.`)) void run(() => del(`/v1/security/domains/${d.id}`), () => { if (selected === d.id) setSelected(null); reloadAll(); });
                      }}
                      aria-label={`Remove ${d.hostname}`}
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
          <form onSubmit={add} className="mt-4 grid gap-3 border-t border-slate-200 pt-4 sm:grid-cols-[1fr_auto_auto] dark:border-slate-800" aria-label="Add domain">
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
      {selected && detail.data && (
        <Card title={`${detail.data.domain.hostname}: details`} className="mt-4">
          {!detail.data.domain.verified && detail.data.domain.verification && (
            <Notice tone="amber">
              <p className="font-medium">Prove you own this domain, then press Verify.</p>
              {detail.data.domain.verification.method === "dns_txt" ? (
                <p className="mt-1 text-sm">
                  Create a <strong>TXT</strong> record named <code className="break-all">{detail.data.domain.verification.name}</code> with the value <code className="break-all">{detail.data.domain.verification.value}</code>.
                </p>
              ) : (
                <p className="mt-1 text-sm">
                  Serve <code className="break-all">https://{detail.data.domain.hostname}{detail.data.domain.verification.path}</code> containing exactly <code className="break-all">{detail.data.domain.verification.value}</code>.
                </p>
              )}
              <p className="mt-1 text-xs">Nothing is scanned until this succeeds. Keep the record in place: ownership is re-checked daily.</p>
            </Notice>
          )}
          {detail.data.domain.verified && (
            <div className="grid gap-4 md:grid-cols-2">
              <section aria-label="TLS">
                <h3 className="mb-1 font-semibold">TLS {detail.data.tls && <Badge tone={gradeTone(detail.data.tls.grade)}>{detail.data.tls.grade}</Badge>}</h3>
                {detail.data.tls ? <Rules rules={detail.data.tls.details.rules} /> : <p className="text-sm text-slate-500">Not checked yet.</p>}
              </section>
              <section aria-label="Security headers">
                <h3 className="mb-1 font-semibold">Security headers {detail.data.headers && <Badge tone={scoreTone(detail.data.headers.score)}>{detail.data.headers.score}/100</Badge>}</h3>
                {detail.data.headers ? <Rules rules={detail.data.headers.details.rules} /> : <p className="text-sm text-slate-500">Not checked yet.</p>}
              </section>
              <section aria-label="DNS records">
                <h3 className="mb-1 font-semibold">DNS records</h3>
                {detail.data.dns ? (
                  <dl className="text-sm">
                    {Object.entries(detail.data.dns.records).map(([type, vals]) => (
                      <div key={type} className="flex gap-2">
                        <dt className="w-14 font-mono">{type}</dt>
                        <dd className="break-all">{vals.length ? vals.join(", ") : "–"}</dd>
                      </div>
                    ))}
                  </dl>
                ) : (
                  <p className="text-sm text-slate-500">Not checked yet.</p>
                )}
                {canManage && (
                  <div className="mt-2 flex flex-wrap gap-3 text-sm">
                    {["A", "AAAA", "CNAME", "MX", "NS", "TXT"].map((t) => (
                      <label key={t} className="flex items-center gap-1">
                        <input
                          type="checkbox"
                          checked={detail.data?.domain.dns_record_types.includes(t) ?? false}
                          onChange={(e) => {
                            const cur = detail.data?.domain.dns_record_types ?? [];
                            const next = e.target.checked ? [...cur, t] : cur.filter((x) => x !== t);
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
                <h3 className="mb-1 font-semibold">Certificates seen in public logs</h3>
                {detail.data.certificates.length === 0 ? (
                  <p className="text-sm text-slate-500">None yet.</p>
                ) : (
                  <ul className="space-y-1 text-sm">
                    {detail.data.certificates.slice(0, 5).map((c) => (
                      <li key={c.serial} className="break-all">
                        {c.issuer} <span className="text-slate-500">{c.not_before ? formatTime(c.not_before) : ""}</span>
                        {!c.baseline && <Badge tone="amber">new</Badge>}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
              <section aria-label="Watched pages" className="md:col-span-2">
                <h3 className="mb-1 font-semibold">Watched pages</h3>
                <p className="mb-2 text-xs text-slate-500">With no pages listed, the home page is watched in dynamic mode. Static: any change is reported. Dynamic: only signs of tampering (new external scripts, defacement wording, a page that shrinks a lot).</p>
                <ul className="mb-2 text-sm">
                  {detail.data.urls.map((u) => (
                    <li key={u.id} className="flex items-center gap-2">
                      <code>{u.path}</code> <Badge>{u.mode}</Badge> {u.status ? <span className="text-slate-500">HTTP {u.status}</span> : null}
                      {canWrite && (
                        <Button variant="secondary" onClick={() => void run(() => del(`/v1/security/domains/${selected}/urls/${u.id}`), detail.reload)} aria-label={`Stop watching ${u.path}`}>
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
                      void run(() => post(`/v1/security/domains/${selected}/urls`, { path: path.trim(), mode }), () => { setPath(""); detail.reload(); });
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
              {canManage && (
                <section aria-label="Port check" className="md:col-span-2">
                  <h3 className="mb-1 font-semibold">Exposed-port check</h3>
                  <p className="mb-2 text-sm">
                    Once a day Vel tries a TCP connection to about 20 well-known ports (databases, remote access, caches) on this domain&apos;s public addresses and reports ports that become reachable. It sends no data. Only enable it for a network you are authorised to test.
                  </p>
                  <label className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={detail.data.domain.port_check_enabled}
                      onChange={(e) => {
                        if (e.target.checked && !window.confirm(`Confirm you are authorised to test the network behind ${detail.data?.domain.hostname}.`)) return;
                        void run(() => patch(`/v1/security/domains/${selected}`, { port_check: e.target.checked }), reloadAll);
                      }}
                    />
                    Check for newly exposed ports
                  </label>
                  {detail.data.ports && <p className="mt-1 text-sm">Open now: {detail.data.ports.open.length ? detail.data.ports.open.join(", ") : "none of the checked ports"}.</p>}
                </section>
              )}
              <section aria-label="Check status" className="md:col-span-2">
                <h3 className="mb-1 font-semibold">Check status</h3>
                <Table headers={["Check", "Last run", "Result", "Next run"]}>
                  {detail.data.schedule.map((s) => (
                    <tr key={s.check}>
                      <td className={td}>{CHECK_LABEL[s.check] ?? s.check}</td>
                      <td className={td}>{s.last_run_at ? relativeTime(s.last_run_at) : "never"}</td>
                      <td className={td}>{s.last_ok === null ? "–" : s.last_ok ? <Badge tone="green">ok</Badge> : <Badge tone="red">failed</Badge>} {s.last_error && <span className="text-xs text-slate-500">{s.last_error}</span>}</td>
                      <td className={td}>{formatTime(s.next_run_at)}</td>
                    </tr>
                  ))}
                </Table>
              </section>
            </div>
          )}
        </Card>
      )}

      <Card
        title="Findings"
        className="mt-4"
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
        {findings.loading && <Loading />}
        {findings.data && findings.data.findings.length === 0 && <Empty>{verifiedDomains === 0 ? "Verify a domain to start collecting findings." : "No findings. Nothing needs attention."}</Empty>}
        {findings.data && findings.data.findings.length > 0 && (
          <Table headers={["Severity", "Finding", "Domain", "Last seen", "Status", ""]}>
            {findings.data.findings.map((f) => (
              <tr key={f.id}>
                <td className={td}>
                  <Badge tone={sevTone(f.severity)}>{f.severity}</Badge>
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
                        <Button
                          key={s}
                          variant="secondary"
                          aria-label={`${s === "acknowledged" ? "Acknowledge" : s === "false_positive" ? "Mark false positive" : s === "resolved" ? "Resolve" : "Reopen"}: ${f.title}`}
                          onClick={() => {
                            const note = s === "false_positive" ? (window.prompt("Why is this a false positive? (optional, shown to your team)") ?? null) : "";
                            if (note === null) return;
                            void run(() => post(`/v1/security/findings/${f.id}/status`, { status: s, note }), reloadAll);
                          }}
                        >
                          {s === "acknowledged" ? "Acknowledge" : s === "false_positive" ? "False positive" : s === "resolved" ? "Resolve" : "Reopen"}
                        </Button>
                      ))}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Card>

      <Card title="Notifications and weekly digest" className="mt-4">
        {settings.error && <ErrorBox message={settings.error} onRetry={settings.reload} />}
        {settingsValue && (
          <form
            className="space-y-3"
            aria-label="Security notifications"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => put("/v1/security/settings", settingsValue), () => { setDraft(null); settings.reload(); }, "Saved.");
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
          <div className="mt-4 border-t border-slate-200 pt-3 dark:border-slate-800">
            <h3 className="mb-1 font-semibold">Latest digest: week of {latest.period_start}</h3>
            <pre className="whitespace-pre-wrap text-sm">{latest.body.summary}</pre>
          </div>
        )}
      </Card>
    </AppShell>
  );
}
