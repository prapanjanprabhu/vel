import { useState, type FormEvent } from "react";
import { errorMessage, post, put } from "@/lib/api";
import { fromLocalInput, toLocalInput } from "@/lib/format";
import type { Member, Schedule } from "@/lib/types";
import { Button, ErrorBox, Field } from "./ui";

export interface ScheduleValues {
  name: string;
  timeZone: string;
  startLocal: string;
  shiftHours: string;
  handoff: string;
  memberIds: string[];
}

/** Returns the request body or an error string. Pure so it can be unit tested. */
export function buildScheduleBody(v: ScheduleValues): { body?: unknown; error?: string } {
  const start = fromLocalInput(v.startLocal);
  if (!start) return { error: "Choose a valid start time." };
  const hours = Number(v.shiftHours);
  if (!Number.isInteger(hours) || hours < 1 || hours > 744) return { error: "Shift length must be a whole number of hours between 1 and 744." };
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(v.handoff)) return { error: "Handoff time must look like 09:00." };
  if (v.memberIds.length === 0) return { error: "Pick at least one person for the rotation." };
  return {
    body: { name: v.name.trim(), time_zone: v.timeZone.trim(), rotation: { start_at: start, shift_hours: hours, handoff_time: v.handoff, member_ids: v.memberIds } },
  };
}

export function ScheduleForm({ members, existing, onDone, onCancel }: { members: Member[]; existing?: Schedule; onDone: () => void; onCancel: () => void }) {
  const rot = existing?.rotation;
  const [name, setName] = useState(existing?.name ?? "");
  const [timeZone, setTimeZone] = useState(existing?.time_zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? "UTC");
  const [startLocal, setStartLocal] = useState(() => toLocalInput(rot ? new Date(rot.start_at) : new Date()));
  const [shiftHours, setShiftHours] = useState(String(rot?.shift_hours ?? 168));
  const [handoff, setHandoff] = useState(rot?.handoff_time ?? "09:00");
  const [memberIds, setMemberIds] = useState<string[]>(rot?.members.map((m) => m.user_id) ?? []);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  function toggle(id: string) {
    setMemberIds((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    const built = buildScheduleBody({ name, timeZone, startLocal, shiftHours, handoff, memberIds });
    if (built.error) {
      setError(built.error);
      return;
    }
    setBusy(true);
    try {
      if (existing) await put(`/v1/oncall/schedules/${existing.id}`, built.body);
      else await post("/v1/oncall/schedules", built.body);
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3" aria-label={existing ? "Edit schedule" : "New schedule"}>
      {error && <ErrorBox message={error} />}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
        <Field label="Time zone" value={timeZone} onChange={(e) => setTimeZone(e.target.value)} hint="IANA name, e.g. Asia/Kolkata or Europe/Berlin." required />
        <Field label="Rotation starts" type="datetime-local" value={startLocal} onChange={(e) => setStartLocal(e.target.value)} required />
        <Field label="Shift length (hours)" type="number" min={1} max={744} value={shiftHours} onChange={(e) => setShiftHours(e.target.value)} hint="168 = one week. Multiples of 24 hand off at the same local time every day, across daylight-saving changes." required />
        <Field label="Handoff time" value={handoff} onChange={(e) => setHandoff(e.target.value)} placeholder="09:00" required />
      </div>
      <fieldset>
        <legend className="mb-1 text-sm font-medium">People in rotation (in the order selected)</legend>
        {members.length === 0 ? (
          <p className="text-sm text-slate-500">No team members found.</p>
        ) : (
          <ul className="space-y-1">
            {members.map((m) => {
              const pos = memberIds.indexOf(m.user_id);
              return (
                <li key={m.user_id}>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={pos >= 0} onChange={() => toggle(m.user_id)} />
                    {m.email}
                    {pos >= 0 && <span className="text-xs text-slate-500">#{pos + 1}</span>}
                  </label>
                </li>
              );
            })}
          </ul>
        )}
      </fieldset>
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          {existing ? "Save schedule" : "Create schedule"}
        </Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
