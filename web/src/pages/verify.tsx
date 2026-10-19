import Head from "next/head";
import Link from "next/link";
import { useState, type ChangeEvent } from "react";
import { VelMark } from "@/components/VelMark";
import { Badge, Button, Card, ErrorBox, Notice, TextArea } from "@/components/ui";
import { parseBundle, verifyBundle, type Bundle, type Verdict } from "@/lib/auditverify";

const OTS_TEXT: Record<Verdict["ots"], string> = {
  none: "This bundle has no OpenTimestamps proof yet. Batches are stamped shortly after each hour ends; download the bundle again later.",
  matches: "An OpenTimestamps proof is attached and is for exactly this batch root. Whether it has reached a Bitcoin block (and which one) is checked with the velaudit command below: a browser should not be asked to trust a block explorer for you.",
  mismatch: "The attached OpenTimestamps proof is for a different digest than this batch root. Do not trust it.",
  unreadable: "The attached OpenTimestamps data could not be read.",
};

/** Public page: checks a proof bundle entirely in the browser. Nothing is uploaded. */
export default function Verify() {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [result, setResult] = useState<{ bundle: Bundle; verdict: Verdict } | null>(null);

  async function check(input: string) {
    setError("");
    setResult(null);
    try {
      const bundle = parseBundle(input);
      setResult({ bundle, verdict: await verifyBundle(bundle) });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not check that bundle.");
    }
  }

  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    if (f.size > 1_000_000) {
      setError("That file is too large to be a proof bundle.");
      return;
    }
    const t = await f.text();
    setText(t);
    await check(t);
  }

  const ok = result && result.verdict.entryHashOk && result.verdict.inBatchOk && result.verdict.ots !== "mismatch" && result.verdict.ots !== "unreadable";

  return (
    <main className="mx-auto max-w-3xl px-4 py-10">
      <div className="aurora-layer" aria-hidden="true" />
      <div className="mb-6 flex items-center gap-2.5">
        <VelMark className="size-8" />
        <span className="text-lg font-semibold tracking-tight">Vel</span>
      </div>
      <Head>
        <title>Verify an audit proof · Vel</title>
      </Head>
      <h1 className="mb-2 text-3xl font-semibold tracking-tight">Verify an audit proof</h1>
      <p className="mb-4 text-slate-600 dark:text-slate-400">
        Vel records every change in a tamper-evident log. Each hour, all entries are hashed into a Merkle tree and the root is timestamped in Bitcoin through OpenTimestamps. Paste a proof bundle (downloaded from the Audit log page by a team admin) to check it here. The bundle is processed in your browser and never uploaded.
      </p>
      <Card title="Proof bundle">
        <div className="space-y-3">
          <TextArea label="Bundle JSON" value={text} onChange={(e) => setText(e.target.value)} rows={8} spellCheck={false} />
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => void check(text)} disabled={!text.trim()}>
              Verify
            </Button>
            <label className="text-sm">
              <span className="mr-2">or choose a file</span>
              <input type="file" accept="application/json,.json" onChange={(e) => void onFile(e)} />
            </label>
          </div>
          {error && <ErrorBox message={error} />}
        </div>
      </Card>

      {result && (
        <Card title="Result" className="mt-4">
          <ul className="space-y-2 text-sm">
            <li>
              {result.verdict.entryHashOk ? <Badge tone="green">ok</Badge> : <Badge tone="red">failed</Badge>} The entry (tenant {result.bundle.entry.tenant_id}, #{result.bundle.entry.seq}, {result.bundle.entry.action} at {result.bundle.entry.at}) hashes to its recorded hash.
            </li>
            <li>
              {result.verdict.inBatchOk ? <Badge tone="green">ok</Badge> : <Badge tone="red">failed</Badge>} It is leaf {result.bundle.batch.leaf_index} of {result.bundle.batch.leaf_count} in the batch for {result.bundle.batch.hour}
              {result.verdict.entryHashOk ? "" : " (not checked: the entry itself failed)"}.
            </li>
            <li>
              <Badge tone={result.verdict.ots === "matches" ? "green" : result.verdict.ots === "none" ? "amber" : "red"}>{result.verdict.ots === "matches" ? "attached" : result.verdict.ots}</Badge> {OTS_TEXT[result.verdict.ots]}
            </li>
          </ul>
          <p className="mt-3 break-all text-xs text-slate-500">Batch root: {result.verdict.root}</p>
          {ok ? (
            <Notice tone="green">This entry is exactly as it was when its batch was built. To confirm the batch itself existed before a given Bitcoin block, run the command below.</Notice>
          ) : (
            <Notice tone="red">Verification failed. The bundle or the log it came from may have been altered.</Notice>
          )}
        </Card>
      )}

      <Card title="Full verification from a terminal" className="mt-4">
        <p className="mb-2 text-sm">The open-source velaudit tool checks everything, including the Bitcoin block header, and also works offline apart from that one lookup:</p>
        <pre className="overflow-x-auto rounded bg-slate-100 p-2 text-xs dark:bg-slate-800">velaudit proof bundle.json</pre>
        <p className="mt-2 text-sm">Published batch roots (anyone can compare): <code>/v1/public/audit/batches</code></p>
      </Card>
      <p className="mt-6 text-sm">
        <Link href="/login">Sign in</Link>
      </p>
    </main>
  );
}
