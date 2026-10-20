import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { useDialogs } from "@/components/dialogs";
import { useToast } from "@/components/toast";
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, Notice, PageHeader, Select, Table, TextArea, td } from "@/components/ui";
import { del, errorMessage, post, put } from "@/lib/api";
import { formatMs } from "@/lib/format";
import { formatTime, relativeTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { BrowserCheck, BrowserRun, SecurityDomain } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

const TEMPLATE = JSON.stringify(
  {
    steps: [
      { action: "goto", path: "/login" },
      { action: "fill", selector: "#email", value: "{{TEST_EMAIL}}" },
      { action: "fill", selector: "#password", value: "{{TEST_PASSWORD}}" },
      { action: "press", key: "Enter" },
      { action: "expect_url", contains: "/dashboard" },
      { action: "expect_text", text: "Welcome" },
    ],
  },
  null,
  2,
);

const REGIONS = [
  { id: "in", label: "India" },
  { id: "eu", label: "Europe" },
  { id: "us", label: "US" },
];

function Runs({ check }: { check: BrowserCheck }) {
  const runs = useQuery<{ runs: BrowserRun[] }>(`/v1/synthetic/checks/${check.id}/runs?limit=20`, 20000);
  if (runs.error) return <ErrorBox message={runs.error} onRetry={runs.reload} />;
  if (!runs.data) return <Loading />;
  if (runs.data.runs.length === 0) return <Empty>No runs yet. The first one starts within a minute of the next schedule, or press Run now.</Empty>;
  return (
    <Table headers={["When", "Region", "Result", "Time", "TTFB", "LCP", "Details"]}>
      {runs.data.runs.map((r) => (
        <tr key={r.id}>
          <td className={td}>{relativeTime(r.started_at)}</td>
          <td className={td}>{r.region}</td>
          <td className={td}>{r.ok ? <Badge tone="green" dot>passed</Badge> : <Badge tone="red" dot>failed at step {r.failed_step}</Badge>}</td>
          <td className={td}>{formatMs(r.duration_ms)}</td>
          <td className={td}>{formatMs(r.ttfb_ms)}</td>
          <td className={td}>{formatMs(r.lcp_ms)}</td>
          <td className={td}>
            {r.error && <span className="block text-xs">{r.error}</span>}
            {r.has_screenshot && (
              <a href={`/v1/synthetic/runs/${r.id}/screenshot`} target="_blank" rel="noreferrer noopener" className="text-xs underline">
                Failure screenshot
              </a>
            )}
          </td>
        </tr>
      ))}
    </Table>
  );
}

function Variables({ check, canManage, onChange }: { check: BrowserCheck; canManage: boolean; onChange: () => void }) {
  const { confirm } = useDialogs();
  const toast = useToast();
  const [name, setName] = useState("");
  const [value, setValue] = useState("");
  const [secret, setSecret] = useState(true);
  const [error, setError] = useState("");

  async function save(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await put(`/v1/synthetic/checks/${check.id}/variables/${name.trim()}`, { value, is_secret: secret });
      setName("");
      setValue("");
      toast.push({ title: "Saved", description: `${name.trim()} is stored encrypted.` });
      onChange();
    } catch (err) {
      setError(errorMessage(err));
    }
  }
  return (
    <div>
      <h3 className="mb-1 font-semibold">Test-account values</h3>
      <p className="mb-2 text-xs text-slate-500">Used as {"{{NAME}}"} in fill steps. Stored encrypted, never shown again, and removed from results and screenshots.</p>
      {error && <ErrorBox message={error} />}
      <ul className="mb-3 space-y-1 text-sm">
        {check.variables.length === 0 && <li className="text-slate-500">None set.</li>}
        {check.variables.map((v) => (
          <li key={v.name} className="flex items-center gap-2">
            <code>{`{{${v.name}}}`}</code> <Badge tone={v.is_secret ? "amber" : "slate"}>{v.is_secret ? "secret" : "plain"}</Badge>
            {canManage && (
              <Button
                variant="secondary"
                aria-label={`Remove ${v.name}`}
                onClick={async () => {
                  if (!(await confirm({ title: `Remove ${v.name}?`, description: "Runs that use it will fail until it is set again.", confirmLabel: "Remove", danger: true }))) return;
                  try {
                    await del(`/v1/synthetic/checks/${check.id}/variables/${v.name}`);
                    onChange();
                  } catch (err) {
                    setError(errorMessage(err));
                  }
                }}
              >
                Remove
              </Button>
            )}
          </li>
        ))}
      </ul>
      {canManage && (
        <form onSubmit={save} className="grid gap-3 sm:grid-cols-[1fr_1fr_auto]" aria-label="Set a test-account value">
          <Field label="Name" value={name} onChange={(e) => setName(e.target.value.toUpperCase())} placeholder="TEST_PASSWORD" required maxLength={64} />
          <Field label="Value" type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)} required minLength={3} maxLength={2048} />
          <div className="flex items-end gap-3">
            <label className="flex items-center gap-1 pb-2 text-sm">
              <input type="checkbox" checked={secret} onChange={(e) => setSecret(e.target.checked)} /> Secret
            </label>
            <Button type="submit">Save</Button>
          </div>
        </form>
      )}
    </div>
  );
}

export default function BrowserChecks() {
  const { can } = useSession();
  const { confirm } = useDialogs();
  const toast = useToast();
  const canWrite = can("member");
  const canManage = can("admin");
  const checks = useQuery<{ checks: BrowserCheck[] }>("/v1/synthetic/checks", 20000);
  const domains = useQuery<{ domains: SecurityDomain[] }>("/v1/security/domains");
  const [selected, setSelected] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [domainId, setDomainId] = useState("");
  const [definition, setDefinition] = useState(TEMPLATE);
  const [interval, setIntervalS] = useState(900);
  const [regions, setRegions] = useState<string[]>(["eu"]);

  const verified = (domains.data?.domains ?? []).filter((d) => d.verified);
  const current = checks.data?.checks.find((c) => c.id === selected) ?? null;

  async function create(e: FormEvent) {
    e.preventDefault();
    setError("");
    let parsed: unknown;
    try {
      parsed = JSON.parse(definition);
    } catch {
      setError("The steps are not valid JSON.");
      return;
    }
    try {
      const c = await post<BrowserCheck>("/v1/synthetic/checks", { name: name.trim(), domain_id: domainId || verified[0]?.id, definition: parsed, interval_s: interval, regions });
      setCreating(false);
      setName("");
      setSelected(c.id);
      toast.push({ title: "Check created", description: "Add any test-account values it uses, then press Run now." });
      checks.reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function act(fn: () => Promise<unknown>, ok?: string) {
    setError("");
    try {
      await fn();
      if (ok) toast.push({ title: ok });
      checks.reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <AppShell title="Browser checks">
      <PageHeader
        title="Browser checks"
        subtitle="Click through your site the way a customer does (log in, fill a form, check out) and get told when a step breaks."
        actions={canWrite && !creating && verified.length > 0 && <Button onClick={() => setCreating(true)}>New browser check</Button>}
      />
      <Notice>
        Each run uses a fresh, locked-down browser that can only visit <strong>your verified domain</strong>. Steps are a fixed list of actions, with no custom code. Test-account values are encrypted, and a screenshot is kept for 7 days on failure, with form fields blanked out.
      </Notice>
      {error && (
        <div className="mt-3">
          <ErrorBox message={error} />
        </div>
      )}
      {domains.data && verified.length === 0 && (
        <div className="mt-3">
          <Notice tone="amber">Browser checks need a verified domain. Add and verify one on the Security page first.</Notice>
        </div>
      )}

      {creating && (
        <Card title="New browser check" className="mt-4">
          <form onSubmit={create} className="space-y-3" aria-label="New browser check">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} placeholder="Customer login" />
              <Select label="Domain" value={domainId || verified[0]?.id || ""} onChange={(e) => setDomainId(e.target.value)}>
                {verified.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname}
                  </option>
                ))}
              </Select>
            </div>
            <TextArea label="Steps (JSON)" value={definition} onChange={(e) => setDefinition(e.target.value)} rows={12} spellCheck={false} className="font-mono" />
            <p className="text-xs text-slate-500">
              Actions: goto (path only), click, fill, press (Enter, Tab, Escape, arrows, Space), expect_text, expect_url, expect_visible, wait_ms. Up to 20 steps.
            </p>
            <div className="grid gap-3 sm:grid-cols-2">
              <Select label="Run every" value={interval} onChange={(e) => setIntervalS(Number(e.target.value))}>
                <option value={300}>5 minutes</option>
                <option value={900}>15 minutes</option>
                <option value={1800}>30 minutes</option>
                <option value={3600}>1 hour</option>
                <option value={86400}>24 hours</option>
              </Select>
              <fieldset>
                <legend className="mb-1.5 text-sm font-medium">Run from</legend>
                <div className="flex gap-4 pt-1">
                  {REGIONS.map((r) => (
                    <label key={r.id} className="flex items-center gap-1 text-sm">
                      <input type="checkbox" checked={regions.includes(r.id)} onChange={() => setRegions((cur) => (cur.includes(r.id) ? cur.filter((x) => x !== r.id) : [...cur, r.id]))} />
                      {r.label}
                    </label>
                  ))}
                </div>
              </fieldset>
            </div>
            <div className="flex gap-2">
              <Button type="submit" disabled={regions.length === 0}>
                Create check
              </Button>
              <Button variant="secondary" onClick={() => setCreating(false)}>
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}

      <Card title="Checks" className="mt-4">
        {checks.error && <ErrorBox message={checks.error} onRetry={checks.reload} />}
        {checks.loading && <Loading />}
        {checks.data && checks.data.checks.length === 0 && <Empty>No browser checks yet.</Empty>}
        {checks.data && checks.data.checks.length > 0 && (
          <Table headers={["Name", "Site", "Last run", "Result", "Every", "Regions", ""]}>
            {checks.data.checks.map((c) => (
              <tr key={c.id}>
                <td className={`${td} font-medium`}>{c.name}</td>
                <td className={`${td} break-all`}>{c.hostname}</td>
                <td className={td}>{c.last_run_at ? relativeTime(c.last_run_at) : "never"}</td>
                <td className={td}>{c.paused ? <Badge>paused</Badge> : c.last_ok === null ? <Badge>waiting</Badge> : c.last_ok ? <Badge tone="green" dot>passing</Badge> : <Badge tone="red" dot>failing</Badge>}</td>
                <td className={td}>{c.interval_s / 60} min</td>
                <td className={td}>{c.regions.join(", ")}</td>
                <td className={`${td} space-x-2 whitespace-nowrap`}>
                  <Button variant="secondary" onClick={() => setSelected(selected === c.id ? null : c.id)} aria-label={`Details for ${c.name}`}>
                    {selected === c.id ? "Hide" : "Details"}
                  </Button>
                  {canWrite && (
                    <Button variant="secondary" aria-label={`Run ${c.name} now`} onClick={() => void act(() => post(`/v1/synthetic/checks/${c.id}/run`), "Run scheduled")}>
                      Run now
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Card>

      {current && (
        <Card title={current.name} className="mt-4" actions={<span className="text-xs text-slate-500">Next run {formatTime(current.next_run_at)}</span>}>
          <div className="space-y-6">
            <div>
              <h3 className="mb-1 font-semibold">Steps</h3>
              <ol className="list-decimal space-y-0.5 pl-5 text-sm">
                {current.definition.steps.map((s, i) => (
                  <li key={i}>
                    <code>{s.action}</code> {s.path ?? s.selector ?? s.key ?? s.text ?? s.contains ?? (s.ms ? `${s.ms} ms` : "")}
                    {s.value ? <span className="text-slate-500"> ← {s.value.startsWith("{{") ? s.value : "text"}</span> : null}
                  </li>
                ))}
              </ol>
              {canWrite && (
                <div className="mt-3 flex gap-2">
                  <Button variant="secondary" onClick={() => void act(() => put(`/v1/synthetic/checks/${current.id}`, { name: current.name, definition: current.definition, interval_s: current.interval_s, timeout_s: current.timeout_s, regions: current.regions, paused: !current.paused }), current.paused ? "Resumed" : "Paused")}>
                    {current.paused ? "Resume" : "Pause"}
                  </Button>
                  <Button
                    variant="danger"
                    onClick={async () => {
                      if (await confirm({ title: `Delete "${current.name}"?`, description: "Its run history, screenshots and test-account values are deleted too.", confirmLabel: "Delete", danger: true })) {
                        await act(() => del(`/v1/synthetic/checks/${current.id}`), "Deleted");
                        setSelected(null);
                      }
                    }}
                  >
                    Delete
                  </Button>
                </div>
              )}
            </div>
            <Variables check={current} canManage={canManage} onChange={checks.reload} />
            <div>
              <h3 className="mb-1 font-semibold">Recent runs</h3>
              <Runs check={current} />
            </div>
          </div>
        </Card>
      )}
    </AppShell>
  );
}
