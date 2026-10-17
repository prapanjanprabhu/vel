import Link from "next/link";
import { useRouter } from "next/router";
import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, PageHeader, Select, Table, severityTone, stateTone, td } from "@/components/ui";
import { errorMessage, post } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Incident, Severity } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

const FILTERS = [
  { value: "active", label: "Active" },
  { value: "resolved", label: "Resolved" },
  { value: "", label: "All" },
];

export default function Incidents() {
  const { can } = useSession();
  const router = useRouter();
  const [state, setState] = useState("active");
  const { data, error, loading, reload } = useQuery<{ incidents: Incident[]; next_cursor: string | null }>(`/v1/incidents?limit=100${state ? `&state=${state}` : ""}`, 10000);
  const [creating, setCreating] = useState(false);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState<Severity>("minor");
  const [formError, setFormError] = useState("");

  async function create(e: FormEvent) {
    e.preventDefault();
    setFormError("");
    try {
      const inc = await post<Incident>("/v1/incidents", { title: title.trim(), severity });
      await router.push({ pathname: "/incident", query: { id: inc.id } });
    } catch (err) {
      setFormError(errorMessage(err));
    }
  }

  return (
    <AppShell title="Incidents">
      <PageHeader title="Incidents" actions={can("member") && !creating && <Button onClick={() => setCreating(true)}>Declare incident</Button>} />
      {creating && (
        <Card title="Declare an incident" className="mb-4">
          <form onSubmit={create} className="space-y-3" aria-label="Declare incident">
            {formError && <ErrorBox message={formError} />}
            <Field label="Title" value={title} onChange={(e) => setTitle(e.target.value)} required maxLength={200} />
            <Select label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
              <option value="minor">Minor</option>
              <option value="major">Major</option>
              <option value="critical">Critical</option>
            </Select>
            <div className="flex gap-2">
              <Button type="submit">Declare</Button>
              <Button variant="secondary" onClick={() => setCreating(false)}>
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}
      <div className="mb-3 flex gap-2" role="group" aria-label="Filter">
        {FILTERS.map((f) => (
          <Button key={f.label} variant={state === f.value ? "primary" : "secondary"} onClick={() => setState(f.value)} aria-pressed={state === f.value}>
            {f.label}
          </Button>
        ))}
      </div>
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && <Loading />}
      {data && (
        <Card>
          {data.incidents.length === 0 ? (
            <Empty>{state === "active" ? "No active incidents. All quiet." : "No incidents."}</Empty>
          ) : (
            <Table headers={["Incident", "Severity", "State", "Source", "Opened"]}>
              {data.incidents.map((i) => (
                <tr key={i.id}>
                  <td className={td}>
                    <Link href={{ pathname: "/incident", query: { id: i.id } }} className="font-medium">
                      {i.title}
                    </Link>
                  </td>
                  <td className={td}>
                    <Badge tone={severityTone(i.severity)}>{i.severity}</Badge>
                  </td>
                  <td className={td}>
                    <Badge tone={stateTone(i.state)}>{i.state}</Badge>
                  </td>
                  <td className={td}>{i.source}</td>
                  <td className={td}>{relativeTime(i.opened_at)}</td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
      )}
    </AppShell>
  );
}
