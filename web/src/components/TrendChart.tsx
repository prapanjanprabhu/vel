import type { InsightAnnotation, InsightDay } from "@/lib/types";

const W = 720;
const H = 160;
const PAD = { l: 8, r: 8, t: 10, b: 22 };

/** Daily success rate as bars on a 90-100% scale (red where it dipped), p95 latency as a line, incidents as markers underneath.
 * Missing days are drawn as gaps, never as 100%. Colour is never the only signal: the table below the chart
 * lists the same numbers. Pure SVG with presentation attributes only, so the strict CSP holds. */
export function TrendChart({ days, annotations }: { days: InsightDay[]; annotations: InsightAnnotation[] }) {
  const first = days[0];
  const last = days[days.length - 1];
  if (!first || !last) return null;
  const bw = (W - PAD.l - PAD.r) / days.length;
  const top = PAD.t;
  const base = H - PAD.b;
  const barH = base - top;
  const p95s = days.map((d) => d.p95_ms).filter((v): v is number => v !== null);
  const maxP = Math.max(1, ...p95s);
  const x = (i: number) => PAD.l + i * bw;
  const line = days
    .map((d, i) => (d.p95_ms === null ? null : `${(x(i) + bw / 2).toFixed(1)},${(base - (d.p95_ms / maxP) * (barH - 6)).toFixed(1)}`))
    .filter((p): p is string => p !== null)
    .join(" ");
  const start = new Date(first.date + "T00:00:00Z").getTime();
  const span = days.length * 86400000;
  const markers = annotations.filter((a) => a.kind === "incident");
  const windows = annotations.filter((a) => a.kind === "maintenance");
  const label = `Daily success rate and p95 latency for ${days.length} days; ${markers.length} incident(s) and ${windows.length} maintenance window(s) marked.`;
  const px = (t: string) => PAD.l + Math.min(Math.max((new Date(t).getTime() - start) / span, 0), 1) * (W - PAD.l - PAD.r);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="h-44 w-full" role="img" aria-label={label}>
      {windows.map((w, i) => (
        <rect key={`w${i}`} x={px(w.start)} y={top} width={Math.max(px(w.end ?? w.start) - px(w.start), 2)} height={barH} className="fill-sky-500/15" />
      ))}
      {days.map((d, i) => {
        if (d.success_rate === null) return <rect key={d.date} x={x(i) + 1} y={base - 2} width={Math.max(bw - 2, 1)} height={2} className="fill-slate-400/40" />;
        // The scale runs from 90% to 100% so that a dip is visible; below 90% the bar is at its minimum.
        const h = Math.max(((Math.min(d.success_rate, 100) - 90) / 10) * (barH - 6), 4);
        return <rect key={d.date} x={x(i) + 1} y={base - h} width={Math.max(bw - 2, 1)} height={h} rx={1.5} className={d.success_rate >= 99.9 ? "fill-emerald-500/60" : d.success_rate >= 99 ? "fill-amber-500/70" : "fill-red-500/70"} />;
      })}
      {line && <polyline points={line} fill="none" strokeWidth={2} strokeLinejoin="round" className="stroke-brand-500" />}
      {markers.map((m, i) => (
        <g key={`i${i}`}>
          <line x1={px(m.start)} x2={px(m.start)} y1={top} y2={base} strokeWidth={1} strokeDasharray="3 3" className="stroke-red-500/70" />
          <circle cx={px(m.start)} cy={base + 8} r={3.5} className="fill-red-500" />
        </g>
      ))}
      <text x={PAD.l} y={H - 4} className="fill-slate-500 text-[10px]">
        {first.date}
      </text>
      <text x={W - PAD.r} y={H - 4} textAnchor="end" className="fill-slate-500 text-[10px]">
        {last.date}
      </text>
    </svg>
  );
}
