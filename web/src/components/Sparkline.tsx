import type { CheckResult } from "@/lib/types";

/** Points for the polyline: x spread evenly, y scaled to the max latency. Failed checks have no latency. */
export function sparkPoints(values: (number | null)[], width: number, height: number): string {
  const nums = values.filter((v): v is number => v !== null);
  const max = Math.max(1, ...nums);
  const step = values.length > 1 ? width / (values.length - 1) : 0;
  return values
    .map((v, i) => (v === null ? null : `${(i * step).toFixed(1)},${(height - (v / max) * (height - 4) - 2).toFixed(1)}`))
    .filter((p): p is string => p !== null)
    .join(" ");
}

/** Latency over time with a red tick under every failed check. Colour is not the only signal: failures also have a text list. */
export function Sparkline({ results }: { results: CheckResult[] }) {
  const chrono = [...results].reverse();
  if (chrono.length < 2) return null;
  const w = 600;
  const h = 80;
  const step = w / (chrono.length - 1);
  const label = `Latency of the last ${chrono.length} checks; ${chrono.filter((r) => !r.ok).length} failed.`;
  return (
    <svg viewBox={`0 0 ${w} ${h + 8}`} className="h-24 w-full" role="img" aria-label={label}>
      <polyline fill="none" strokeWidth="2" className="stroke-indigo-500" points={sparkPoints(chrono.map((r) => r.latency_ms), w, h)} />
      {chrono.map((r, i) => (!r.ok ? <rect key={`${r.checked_at}-${r.region}`} x={i * step - 1.5} y={h} width="3" height="8" className="fill-red-600" /> : null))}
    </svg>
  );
}
