import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, PageHeader, Select, Table, td } from "@/components/ui";
import { del, errorMessage, post } from "@/lib/api";
import { formatTime, fromLocalInput, toLocalInput } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { MaintenanceWindow, Monitor } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

export default function Maintenance() {
  const { can } = useSession();
  const windows = useQuery<{ maintenance_windows: MaintenanceWindow[] }>("/v1/maintenance-windows", 30000);
  const monitors = useQuery<{ monitors: Monitor[] }>("/v1/monitors?limit=100");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [starts, setStarts] = useState(() => toLocalInput(new Date(Date.now() + 3600 * 1000)));
  const [ends, setEnds] = useState(() => toLocalInput(new Date(Date.now() + 2 * 3600 * 1000)));
  const [recurrence, setRecurrence] = useState<"none" | "weekly">("none");
  const [selected, setSelected] = useState<string[]>([]);

  const names = new Map((monitors.data?.monitors ?? []).map((m) => [m.id, m.name]));

  async function create(e: FormEvent) {
    e.preventDefault();
    setError("");
    const s = fromLocalInput(starts);
    const en = fromLocalInput(ends);
    if (!s || !en || new Date(en) <= new Date(s)) {
      setError("The end must be after the start.");
      return;
    }
    try {
      await post("/v1/maintenance-windows", { name: name.trim(), starts_at: s, ends_at: en, recurrence, suppress_alerts: true, monitor_ids: selected });
      setCreating(false);
      setName("");
      setSelected([]);
      windows.reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function remove(w: MaintenanceWindow) {
    setError("");
    try {
      await del(`/v1/maintenance-windows/${w.id}`);
      windows.reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <AppShell title="Maintenance">
      <PageHeader
        title="Maintenance windows"
        subtitle="Checks keep running; incidents and alerts are suppressed for the chosen monitors."
        actions={can("member") && !creating && <Button onClick={() => setCreating(true)}>Schedule maintenance</Button>}
      />
      {error && <ErrorBox message={error} />}
      {creating && (
        <Card title="Schedule maintenance" className="mb-4">
          <form onSubmit={create} className="space-y-3" aria-label="New maintenance window">
            <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Starts" type="datetime-local" value={starts} onChange={(e) => setStarts(e.target.value)} required />
              <Field label="Ends" type="datetime-local" value={ends} onChange={(e) => setEnds(e.target.value)} required />
              <Select label="Repeats" value={recurrence} onChange={(e) => setRecurrence(e.target.value as "none" | "weekly")}>
                <option value="none">Once</option>
                <option value="weekly">Every week</option>
              </Select>
            </div>
            <fieldset>
              <legend className="mb-1 text-sm font-medium">Monitors (none selected = every monitor)</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-1">
                {(monitors.data?.monitors ?? []).map((m) => (
                  <label key={m.id} className="flex items-center gap-1 text-sm">
                    <input type="checkbox" checked={selected.includes(m.id)} onChange={() => setSelected((cur) => (cur.includes(m.id) ? cur.filter((x) => x !== m.id) : [...cur, m.id]))} />
                    {m.name}
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="flex gap-2">
              <Button type="submit">Schedule</Button>
              <Button variant="secondary" onClick={() => setCreating(false)}>
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}
      {windows.error && <ErrorBox message={windows.error} onRetry={windows.reload} />}
      {windows.loading && <Loading />}
      {windows.data && (
        <Card>
          {windows.data.maintenance_windows.length === 0 ? (
            <Empty>No maintenance windows.</Empty>
          ) : (
            <Table headers={["Name", "When", "Applies to", "Status", ""]}>
              {windows.data.maintenance_windows.map((w) => (
                <tr key={w.id}>
                  <td className={td}>{w.name}</td>
                  <td className={td}>
                    {formatTime(w.starts_at)} – {formatTime(w.ends_at)} {w.recurrence === "weekly" && <Badge>weekly</Badge>}
                  </td>
                  <td className={td}>{w.monitor_ids.length === 0 ? "All monitors" : w.monitor_ids.map((id) => names.get(id) ?? "(deleted)").join(", ")}</td>
                  <td className={td}>{w.active ? <Badge tone="amber">active now</Badge> : <Badge>scheduled</Badge>}</td>
                  <td className={td}>
                    {can("member") && (
                      <Button variant="secondary" onClick={() => void remove(w)}>
                        {w.active ? "End now" : "Delete"}
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
      )}
    </AppShell>
  );
}
