import Link from "next/link";
import { useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge, Button, Card, Empty, ErrorBox, Loading, Notice, PageHeader, Table, td } from "@/components/ui";
import { ApiError, errorMessage, get } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { AuditEntry, AuditReport } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";

export default function Audit() {
  const { can } = useSession();
  const [after, setAfter] = useState(0);
  const [rows, setRows] = useState<AuditEntry[]>([]);
  const page = useQuery<{ entries: AuditEntry[]; next_after: number | null }>(can("admin") ? `/v1/audit?limit=100&after=${after}` : null);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState("");
  const [bundle, setBundle] = useState<{ seq: number; json: string } | null>(null);
  const [proofNote, setProofNote] = useState("");

  // Accumulate pages as they arrive.
  const shown = page.data ? [...rows.filter((r) => !page.data?.entries.some((e) => e.seq === r.seq)), ...page.data.entries].sort((a, b) => b.seq - a.seq) : rows;

  async function verify() {
    setError("");
    setVerifying(true);
    try {
      setReport(await get<AuditReport>("/v1/audit/verify"));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setVerifying(false);
    }
  }

  async function proof(seq: number) {
    setError("");
    setProofNote("");
    setBundle(null);
    try {
      const b = await get<unknown>(`/v1/audit/${seq}/proof`);
      setBundle({ seq, json: JSON.stringify(b, null, 2) });
    } catch (e) {
      if (e instanceof ApiError && e.code === "not_anchored_yet") setProofNote(e.message);
      else setError(errorMessage(e));
    }
  }

  return (
    <AppShell title="Audit log">
      <PageHeader title="Audit log" subtitle="Every sensitive change, in a hash chain that is anchored in Bitcoin each hour. Admins only." />
      {!can("admin") && (
        <Card>
          <Empty>Only admins and owners can read the audit log.</Empty>
        </Card>
      )}
      {can("admin") && (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <Button onClick={() => void verify()} disabled={verifying}>
              {verifying ? "Verifying…" : "Verify the whole chain"}
            </Button>
            <a href="/v1/audit/export" download className="text-sm underline">
              Download all entries (NDJSON)
            </a>
            <Link href="/verify" className="text-sm underline">
              Verify a proof bundle
            </Link>
          </div>
          {error && <ErrorBox message={error} />}
          {report && (
            <div className="mb-4">
              <Notice tone={report.ok ? "green" : "red"}>
                <p className="font-medium">
                  {report.ok ? "The chain is intact." : "Problems found."} {report.entries} entries verified; head #{report.head.seq}.
                </p>
                <p className="break-all font-mono text-xs">{report.head.hash}</p>
                {report.problem && (
                  <p className="mt-1">
                    The chain breaks at entry #{report.problem.seq}: {report.problem.reason}.
                  </p>
                )}
                <p className="mt-1 text-sm">
                  {report.anchors.hours_checked} hourly batches cross-checked, {report.anchors.hours_anchored_in_bitcoin} confirmed in Bitcoin.
                </p>
                {report.anchors.issues.map((i) => (
                  <p key={`${i.hour}-${i.kind}`} className="mt-1 text-sm">
                    <Badge tone="red">{i.kind.replace(/_/g, " ")}</Badge> {formatTime(i.hour)}: {i.detail}
                  </p>
                ))}
                <p className="mt-2 text-xs">Keep a copy of the head above. A chain cannot prove that its newest entries were not removed; a head you saved earlier can.</p>
              </Notice>
            </div>
          )}
          {proofNote && (
            <div className="mb-4">
              <Notice tone="amber">{proofNote}</Notice>
            </div>
          )}
          {bundle && (
            <Card title={`Proof bundle for entry #${bundle.seq}`} className="mb-4">
              <p className="mb-2 text-sm">Save this as a .json file. Anyone can check it on the verify page or with the velaudit command, without trusting Vel.</p>
              <textarea readOnly className="h-48 w-full rounded border border-slate-300 bg-white p-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900" value={bundle.json} aria-label="Proof bundle JSON" />
            </Card>
          )}
          <Card title="Entries">
            {page.error && <ErrorBox message={page.error} onRetry={page.reload} />}
            {page.loading && shown.length === 0 && <Loading />}
            {shown.length === 0 && !page.loading && <Empty>No entries.</Empty>}
            {shown.length > 0 && (
              <Table headers={["#", "When", "Who", "Action", "Resource", ""]}>
                {shown.map((e) => (
                  <tr key={e.seq}>
                    <td className={td}>{e.seq}</td>
                    <td className={td}>{formatTime(e.at)}</td>
                    <td className={`${td} break-all`}>
                      {e.actor_kind}
                      {e.actor_id ? ` ${e.actor_id.slice(0, 8)}` : ""}
                    </td>
                    <td className={td}>{e.action}</td>
                    <td className={`${td} break-all`}>{e.resource}</td>
                    <td className={td}>
                      <Button variant="secondary" onClick={() => void proof(e.seq)}>
                        Proof
                      </Button>
                    </td>
                  </tr>
                ))}
              </Table>
            )}
            {page.data?.next_after != null && (
              <div className="mt-3">
                <Button
                  variant="secondary"
                  onClick={() => {
                    setRows(shown);
                    setAfter(page.data?.next_after ?? 0);
                  }}
                >
                  Load more
                </Button>
              </div>
            )}
          </Card>
        </>
      )}
    </AppShell>
  );
}
