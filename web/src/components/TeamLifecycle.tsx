import { AlertTriangle, Download } from "lucide-react";
import { useState, type FormEvent } from "react";
import { del, errorMessage, post } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { TeamState } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";
import { useDialogs } from "./dialogs";
import { Button, Card, ErrorBox, Field, Notice } from "./ui";

/** Shown on every page to the owner while the team is scheduled for deletion. */
export function DeletionBanner() {
  const { can } = useSession();
  const state = useQuery<TeamState>(can("owner") ? "/v1/tenant" : null, 120000);
  const [error, setError] = useState("");
  if (!state.data || state.data.status !== "deleting") return null;
  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-3.5 text-sm" role="alert">
      <span className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-red-600" aria-hidden="true" />
        <span>
          This team is scheduled for deletion on <strong>{state.data.purge_after ? formatTime(state.data.purge_after) : "a set date"}</strong>. Until then it is frozen: monitoring has stopped and only you can export the data or cancel.
          {error && <span className="block text-red-700">{error}</span>}
        </span>
      </span>
      <span className="flex gap-2">
        <a className="inline-flex items-center gap-1 underline" href="/v1/tenant/export" download>
          <Download className="size-4" aria-hidden="true" /> Export data
        </a>
        <Button
          onClick={async () => {
            try {
              await del("/v1/tenant/deletion");
              window.location.reload();
            } catch (e) {
              setError(errorMessage(e));
            }
          }}
        >
          Cancel deletion
        </Button>
      </span>
    </div>
  );
}

/** Settings card (owner only): export everything, or schedule the team for deletion after a 14-day grace period. */
export function TeamData() {
  const { confirm } = useDialogs();
  const state = useQuery<TeamState>("/v1/tenant");
  const [slug, setSlug] = useState("");
  const [error, setError] = useState("");

  async function request(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (!(await confirm({ title: "Delete this team?", description: "Monitoring stops now. After 14 days all of the team's data is permanently deleted. You can cancel during that time.", confirmLabel: "Schedule deletion", danger: true }))) return;
    try {
      await post("/v1/tenant/deletion", { confirm: slug.trim() });
      window.location.reload();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <Card title="Your data">
      <div className="space-y-5 text-sm">
        <div>
          <h3 className="mb-1 font-semibold">Export</h3>
          <p className="mb-2 text-slate-600 dark:text-slate-400">Download everything Vel holds for this team as one JSON file: monitors, incidents, status pages, notification settings, security findings, browser checks and results. Secrets (notification credentials, API key hashes, test-account values) are never included. Needs a recent sign-in; one export every 10 minutes.</p>
          <a className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300/80 px-3 py-2 font-medium no-underline hover:bg-slate-500/10" href="/v1/tenant/export" download>
            <Download className="size-4" aria-hidden="true" /> Download my data
          </a>
        </div>
        <div className="border-t border-red-500/20 pt-4">
          <h3 className="mb-1 font-semibold text-red-700 dark:text-red-400">Delete this team</h3>
          <p className="mb-2 text-slate-600 dark:text-slate-400">
            Deleting is scheduled for 14 days from now so you can change your mind. Monitoring stops immediately and API keys are revoked. After that, the team and all its data are removed for good; only a minimal integrity record of the audit log remains, with its contents unreadable. Cancel any paid subscription first.
          </p>
          {state.error && <ErrorBox message={state.error} onRetry={state.reload} />}
          {error && <ErrorBox message={error} />}
          {state.data?.status === "deleting" ? (
            <Notice tone="amber">Deletion is already scheduled for {state.data.purge_after ? formatTime(state.data.purge_after) : "a set date"}.</Notice>
          ) : (
            state.data && (
              <form onSubmit={request} className="flex flex-wrap items-end gap-3" aria-label="Delete team">
                <Field label={`Type the team address (${state.data.slug}) to confirm`} value={slug} onChange={(e) => setSlug(e.target.value)} autoComplete="off" required />
                <Button type="submit" variant="danger" disabled={slug.trim().toLowerCase() !== state.data.slug.toLowerCase()}>
                  Schedule deletion
                </Button>
              </form>
            )
          )}
        </div>
      </div>
    </Card>
  );
}
