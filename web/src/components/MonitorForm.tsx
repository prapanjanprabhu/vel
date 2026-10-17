import { useState, type FormEvent } from "react";
import { errorMessage, post } from "@/lib/api";
import type { Monitor } from "@/lib/types";
import { Button, ErrorBox, Field, Select } from "./ui";

const REGIONS = [
  { id: "in", label: "India" },
  { id: "eu", label: "Europe" },
  { id: "us", label: "US" },
];

type MonitorType = Monitor["type"];

export interface MonitorBody {
  name: string;
  type: MonitorType;
  target?: string;
  interval_s?: number;
  regions?: string[];
  config?: Record<string, unknown>;
}

/** Builds the request body from the form values. Pure so it can be unit tested. */
export function buildMonitorBody(v: { name: string; type: MonitorType; target: string; interval: string; regions: string[]; keyword: string; keywordAbsent: boolean; expectedEvery: string; grace: string }): MonitorBody {
  const body: MonitorBody = { name: v.name.trim(), type: v.type };
  if (v.type === "heartbeat") {
    body.config = { expected_every_s: Number(v.expectedEvery), grace_s: Number(v.grace) };
    return body;
  }
  body.target = v.target.trim();
  if (v.interval) body.interval_s = Number(v.interval);
  body.regions = v.regions;
  if (v.type === "keyword") body.config = { keyword: v.keyword, keyword_absent: v.keywordAbsent };
  return body;
}

export function MonitorForm({ onCreated, onCancel }: { onCreated: (m: Monitor) => void; onCancel: () => void }) {
  const [name, setName] = useState("");
  const [type, setType] = useState<MonitorType>("http");
  const [target, setTarget] = useState("");
  const [interval, setInterval] = useState("300");
  const [regions, setRegions] = useState<string[]>(["in", "eu", "us"]);
  const [keyword, setKeyword] = useState("");
  const [keywordAbsent, setKeywordAbsent] = useState(false);
  const [expectedEvery, setExpectedEvery] = useState("86400");
  const [grace, setGrace] = useState("600");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const placeholder = type === "ssl" ? "example.com" : type === "tcp" ? "example.com:443" : "https://example.com/health";

  function toggle(r: string) {
    setRegions((cur) => (cur.includes(r) ? cur.filter((x) => x !== r) : [...cur, r]));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (type !== "heartbeat" && regions.length < 2) {
      setError("Select at least two regions so outages are confirmed by agreement between regions.");
      return;
    }
    setBusy(true);
    try {
      const m = await post<Monitor>("/v1/monitors", buildMonitorBody({ name, type, target, interval, regions, keyword, keywordAbsent, expectedEvery, grace }));
      onCreated(m);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3" aria-label="New monitor">
      {error && <ErrorBox message={error} />}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
        <Select label="Type" value={type} onChange={(e) => setType(e.target.value as MonitorType)}>
          <option value="http">HTTP(S)</option>
          <option value="keyword">Keyword</option>
          <option value="ssl">SSL certificate</option>
          <option value="tcp">TCP port</option>
          <option value="heartbeat">Heartbeat (cron job)</option>
        </Select>
      </div>
      {type === "heartbeat" ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Expected every (seconds)" type="number" min={60} max={604800} value={expectedEvery} onChange={(e) => setExpectedEvery(e.target.value)} required />
          <Field label="Grace (seconds)" type="number" min={0} max={86400} value={grace} onChange={(e) => setGrace(e.target.value)} required />
        </div>
      ) : (
        <>
          <Field label="Target" value={target} onChange={(e) => setTarget(e.target.value)} placeholder={placeholder} required />
          {type === "keyword" && (
            <div className="grid items-end gap-3 sm:grid-cols-2">
              <Field label="Keyword" value={keyword} onChange={(e) => setKeyword(e.target.value)} required maxLength={256} />
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={keywordAbsent} onChange={(e) => setKeywordAbsent(e.target.checked)} />
                Alert when the keyword is present
              </label>
            </div>
          )}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Check every (seconds)" type="number" min={60} max={86400} value={interval} onChange={(e) => setInterval(e.target.value)} hint="Free plan minimum is 300." />
            <fieldset>
              <legend className="mb-1 text-sm font-medium">Regions</legend>
              <div className="flex gap-4 pt-1">
                {REGIONS.map((r) => (
                  <label key={r.id} className="flex items-center gap-1 text-sm">
                    <input type="checkbox" checked={regions.includes(r.id)} onChange={() => toggle(r.id)} />
                    {r.label}
                  </label>
                ))}
              </div>
            </fieldset>
          </div>
        </>
      )}
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          Create monitor
        </Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
