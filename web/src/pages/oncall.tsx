import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { ScheduleForm } from "@/components/ScheduleForm";
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, PageHeader, Select, Table, td } from "@/components/ui";
import { del, errorMessage, post } from "@/lib/api";
import { formatTime, fromLocalInput, toLocalInput } from "@/lib/format";
import { useDialogs } from "@/components/dialogs";
import { useSession } from "@/lib/session";
import type { Member, Schedule, Shift } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

export default function OnCall() {
  const { can } = useSession();
  const schedules = useQuery<{ schedules: Schedule[] }>("/v1/oncall/schedules", 30000);
  const members = useQuery<{ members: Member[] }>("/v1/members");
  const [creating, setCreating] = useState(false);
  const emails = new Map((members.data?.members ?? []).map((m) => [m.user_id, m.email]));

  return (
    <AppShell title="On-call">
      <PageHeader
        title="On-call"
        subtitle="Who is paged first. Escalation policies decide what happens when nobody responds."
        actions={can("member") && !creating && <Button onClick={() => setCreating(true)}>New schedule</Button>}
      />
      {creating && (
        <Card title="New schedule" className="mb-4">
          <ScheduleForm
            members={members.data?.members ?? []}
            onCancel={() => setCreating(false)}
            onDone={() => {
              setCreating(false);
              schedules.reload();
            }}
          />
        </Card>
      )}
      {schedules.error && <ErrorBox message={schedules.error} onRetry={schedules.reload} />}
      {schedules.loading && <Loading />}
      {schedules.data && schedules.data.schedules.length === 0 && !creating && (
        <Card>
          <Empty>No schedules yet.</Empty>
        </Card>
      )}
      <div className="space-y-4">
        {schedules.data?.schedules.map((s) => (
          <ScheduleCard key={s.id} schedule={s} members={members.data?.members ?? []} emails={emails} canWrite={can("member")} onChange={schedules.reload} />
        ))}
      </div>
    </AppShell>
  );
}

function ScheduleCard({ schedule: s, members, emails, canWrite, onChange }: { schedule: Schedule; members: Member[]; emails: Map<string, string>; canWrite: boolean; onChange: () => void }) {
  const { confirm } = useDialogs();
  const [editing, setEditing] = useState(false);
  const [showShifts, setShowShifts] = useState(false);
  const [error, setError] = useState("");
  const shifts = useQuery<{ shifts: Shift[] }>(showShifts ? `/v1/oncall/schedules/${s.id}/shifts` : null);
  const [ovUser, setOvUser] = useState("");
  const [ovStart, setOvStart] = useState(() => toLocalInput(new Date()));
  const [ovEnd, setOvEnd] = useState(() => toLocalInput(new Date(Date.now() + 24 * 3600 * 1000)));

  const who = (id: string | null | undefined) => (id ? (emails.get(id) ?? "a team member") : "nobody");

  async function run(fn: () => Promise<unknown>) {
    setError("");
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function addOverride(e: FormEvent) {
    e.preventDefault();
    const starts = fromLocalInput(ovStart);
    const ends = fromLocalInput(ovEnd);
    if (!ovUser || !starts || !ends) {
      setError("Choose a person and valid start and end times.");
      return;
    }
    await run(() => post(`/v1/oncall/schedules/${s.id}/overrides`, { user_id: ovUser, starts_at: starts, ends_at: ends }));
  }

  if (editing) {
    return (
      <Card title={`Edit ${s.name}`}>
        <ScheduleForm
          members={members}
          existing={s}
          onCancel={() => setEditing(false)}
          onDone={() => {
            setEditing(false);
            onChange();
          }}
        />
      </Card>
    );
  }

  return (
    <Card
      title={s.name}
      actions={
        canWrite && (
          <div className="flex gap-2">
            <Button variant="secondary" onClick={() => setEditing(true)}>
              Edit
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                void confirm({ title: `Delete schedule "${s.name}"?`, description: "Escalation steps that use it will be skipped.", confirmLabel: "Delete", danger: true }).then((ok) => {
                  if (ok) void run(() => del(`/v1/oncall/schedules/${s.id}`));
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
        On call now: <strong>{who(s.on_call.user_id)}</strong> {s.on_call.source === "override" && <Badge tone="amber">override</Badge>}
        {s.on_call.until && <span className="text-slate-500"> until {formatTime(s.on_call.until)}</span>}
      </p>
      {s.rotation && (
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          {s.rotation.shift_hours % 24 === 0 ? `${s.rotation.shift_hours / 24}-day` : `${s.rotation.shift_hours}-hour`} shifts at {s.rotation.handoff_time} ({s.time_zone}) · {s.rotation.members.map((m) => m.email).join(" → ")}
        </p>
      )}

      <h3 className="mb-1 mt-4 text-sm font-semibold">Overrides</h3>
      {s.overrides.length === 0 ? (
        <p className="text-sm text-slate-500">None.</p>
      ) : (
        <ul className="space-y-1 text-sm">
          {s.overrides.map((o) => (
            <li key={o.id} className="flex items-center justify-between gap-2">
              <span>
                {who(o.user_id)}: {formatTime(o.starts_at)} – {formatTime(o.ends_at)}
              </span>
              {canWrite && (
                <Button variant="secondary" onClick={() => void run(() => del(`/v1/oncall/schedules/${s.id}/overrides/${o.id}`))}>
                  Remove
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {canWrite && (
        <form onSubmit={addOverride} className="mt-3 grid items-end gap-2 sm:grid-cols-4" aria-label={`Add override to ${s.name}`}>
          <Select label="Cover by" value={ovUser} onChange={(e) => setOvUser(e.target.value)}>
            <option value="">Choose…</option>
            {members.map((m) => (
              <option key={m.user_id} value={m.user_id}>
                {m.email}
              </option>
            ))}
          </Select>
          <Field label="From" type="datetime-local" value={ovStart} onChange={(e) => setOvStart(e.target.value)} />
          <Field label="Until" type="datetime-local" value={ovEnd} onChange={(e) => setOvEnd(e.target.value)} />
          <Button type="submit" variant="secondary">
            Add override
          </Button>
        </form>
      )}

      <div className="mt-4">
        <Button variant="secondary" onClick={() => setShowShifts((v) => !v)} aria-expanded={showShifts}>
          {showShifts ? "Hide upcoming shifts" : "Show upcoming shifts"}
        </Button>
        {showShifts && shifts.loading && <Loading />}
        {showShifts && shifts.error && <ErrorBox message={shifts.error} />}
        {shifts.data && (
          <div className="mt-2">
            <Table headers={["Who", "From", "To"]}>
              {shifts.data.shifts.slice(0, 12).map((sh) => (
                <tr key={sh.start}>
                  <td className={td}>{who(sh.user_id)}</td>
                  <td className={td}>{formatTime(sh.start)}</td>
                  <td className={td}>{formatTime(sh.end)}</td>
                </tr>
              ))}
            </Table>
          </div>
        )}
      </div>
    </Card>
  );
}
