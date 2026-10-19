import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { Button, Card, Empty, ErrorBox, Field, Loading, PageHeader, Select } from "@/components/ui";
import { del, errorMessage, post, put } from "@/lib/api";
import { validatePolicy } from "@/lib/policy";
import { useDialogs } from "@/components/dialogs";
import { useSession } from "@/lib/session";
import type { Channel, EscalationPolicy, EscalationStep, Member, Schedule } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

interface Targets {
  schedules: Schedule[];
  members: Member[];
  channels: Channel[];
}

export default function Escalation() {
  const { can } = useSession();
  const { confirm } = useDialogs();
  const policies = useQuery<{ policies: EscalationPolicy[] }>("/v1/escalation-policies");
  const schedules = useQuery<{ schedules: Schedule[] }>("/v1/oncall/schedules");
  const members = useQuery<{ members: Member[] }>("/v1/members");
  const channels = useQuery<{ channels: Channel[] }>("/v1/alert-channels");
  const [editing, setEditing] = useState<EscalationPolicy | "new" | null>(null);
  const [error, setError] = useState("");

  const targets: Targets = { schedules: schedules.data?.schedules ?? [], members: members.data?.members ?? [], channels: (channels.data?.channels ?? []).filter((c) => c.verified) };
  const label = (s: EscalationStep) => {
    const name =
      s.target_kind === "schedule" ? targets.schedules.find((x) => x.id === s.target_id)?.name : s.target_kind === "user" ? targets.members.find((x) => x.user_id === s.target_id)?.email : targets.channels.find((x) => x.id === s.target_id)?.name;
    return `${s.target_kind}: ${name ?? "(unavailable)"}`;
  };

  async function remove(p: EscalationPolicy) {
    if (!(await confirm({ title: `Delete policy "${p.name}"?`, description: "Alert routes that use it will no longer escalate.", confirmLabel: "Delete", danger: true }))) return;
    setError("");
    try {
      await del(`/v1/escalation-policies/${p.id}`);
      policies.reload();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <AppShell title="Escalation">
      <PageHeader
        title="Escalation policies"
        subtitle="Step 1 runs when an incident opens; each later step runs after the wait unless someone acknowledges."
        actions={can("member") && !editing && <Button onClick={() => setEditing("new")}>New policy</Button>}
      />
      {error && <ErrorBox message={error} />}
      {policies.error && <ErrorBox message={policies.error} onRetry={policies.reload} />}
      {policies.loading && <Loading />}
      {editing && (
        <Card title={editing === "new" ? "New policy" : `Edit ${editing.name}`} className="mb-4">
          <PolicyForm
            key={editing === "new" ? "new" : editing.id}
            existing={editing === "new" ? undefined : editing}
            targets={targets}
            onCancel={() => setEditing(null)}
            onDone={() => {
              setEditing(null);
              policies.reload();
            }}
          />
        </Card>
      )}
      {policies.data && policies.data.policies.length === 0 && !editing && (
        <Card>
          <Empty>No policies yet. Create one, then attach it to an alert route.</Empty>
        </Card>
      )}
      <div className="space-y-4">
        {policies.data?.policies.map((p) => (
          <Card
            key={p.id}
            title={p.name}
            actions={
              can("member") && (
                <div className="flex gap-2">
                  <Button variant="secondary" onClick={() => setEditing(p)}>
                    Edit
                  </Button>
                  <Button variant="danger" onClick={() => void remove(p)}>
                    Delete
                  </Button>
                </div>
              )
            }
          >
            <ol className="list-decimal space-y-1 pl-5 text-sm">
              {p.steps.map((s, i) => (
                <li key={`${s.target_id}-${i}`}>
                  {label(s)} <span className="text-slate-500">· then wait {s.wait_minutes} min</span>
                </li>
              ))}
            </ol>
          </Card>
        ))}
      </div>
    </AppShell>
  );
}

function PolicyForm({ existing, targets, onDone, onCancel }: { existing?: EscalationPolicy; targets: Targets; onDone: () => void; onCancel: () => void }) {
  const [name, setName] = useState(existing?.name ?? "");
  const [steps, setSteps] = useState<EscalationStep[]>(existing?.steps ?? [{ target_kind: "schedule", target_id: "", wait_minutes: 10 }]);
  const [error, setError] = useState("");

  function update(i: number, patch: Partial<EscalationStep>) {
    setSteps((cur) => cur.map((s, j) => (j === i ? { ...s, ...patch } : s)));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const problem = validatePolicy(name, steps);
    if (problem) {
      setError(problem);
      return;
    }
    setError("");
    try {
      const body = { name: name.trim(), steps };
      if (existing) await put(`/v1/escalation-policies/${existing.id}`, body);
      else await post("/v1/escalation-policies", body);
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  const options = (kind: EscalationStep["target_kind"]) =>
    kind === "schedule" ? targets.schedules.map((s) => ({ id: s.id, label: s.name })) : kind === "user" ? targets.members.map((m) => ({ id: m.user_id, label: m.email })) : targets.channels.map((c) => ({ id: c.id, label: `${c.name} (${c.kind})` }));

  return (
    <form onSubmit={submit} className="space-y-3" aria-label="Escalation policy">
      {error && <ErrorBox message={error} />}
      <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
      {steps.map((s, i) => (
        <div key={i} className="grid items-end gap-2 rounded border border-slate-200 p-2 sm:grid-cols-4 dark:border-slate-800">
          <Select label={`Step ${i + 1}: notify`} value={s.target_kind} onChange={(e) => update(i, { target_kind: e.target.value as EscalationStep["target_kind"], target_id: "" })}>
            <option value="schedule">On-call schedule</option>
            <option value="user">A person</option>
            <option value="channel">A channel</option>
          </Select>
          <Select label="Who" value={s.target_id} onChange={(e) => update(i, { target_id: e.target.value })}>
            <option value="">Choose…</option>
            {options(s.target_kind).map((o) => (
              <option key={o.id} value={o.id}>
                {o.label}
              </option>
            ))}
          </Select>
          <Field label="Then wait (minutes)" type="number" min={0} max={1440} value={s.wait_minutes} onChange={(e) => update(i, { wait_minutes: Number(e.target.value) })} />
          <Button variant="secondary" onClick={() => setSteps((cur) => cur.filter((_, j) => j !== i))} disabled={steps.length === 1}>
            Remove step
          </Button>
        </div>
      ))}
      <div className="flex gap-2">
        <Button variant="secondary" onClick={() => setSteps((cur) => [...cur, { target_kind: "user", target_id: "", wait_minutes: 15 }])} disabled={steps.length >= 10}>
          Add step
        </Button>
        <Button type="submit">Save policy</Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
