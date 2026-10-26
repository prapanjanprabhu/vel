import { useState, type FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { TeamData } from "@/components/TeamLifecycle";
import { Badge, Button, Card, Empty, ErrorBox, Field, Notice, PageHeader, Select, Table, td } from "@/components/ui";
import { ApiError, del, errorMessage, post, put, setCsrf } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { ApiKey, Channel, Member, Passkey, Role } from "@/lib/types";
import { useQuery } from "@/lib/useQuery";
import { createPasskey, isCancelled, passkeysSupported } from "@/lib/webauthn";

export default function Settings() {
  const { me, can, refresh } = useSession();
  return (
    <AppShell title="Settings">
      <PageHeader title="Settings" subtitle={me ? `${me.profile.email} · ${me.role}` : undefined} />
      <div className="space-y-4">
        <Security onChange={refresh} totpEnabled={me?.profile.totp_enabled ?? false} fresh={me?.fresh ?? false} />
        <Contacts />
        {can("admin") && <ApiKeys />}
        <Members />
        {can("owner") && <TeamData />}
      </div>
    </AppShell>
  );
}

/** Sensitive actions need a recently verified session; tell the user instead of showing a bare 403. */
function reauthHint(e: unknown): string {
  if (e instanceof ApiError && e.code === "reauth_required") return "For your security, sign out and sign in again, then retry this action.";
  return errorMessage(e);
}

function Security({ totpEnabled, fresh, onChange }: { totpEnabled: boolean; fresh: boolean; onChange: () => Promise<void> }) {
  const passkeys = useQuery<{ passkeys: Passkey[] }>("/v1/auth/passkeys");
  const [error, setError] = useState("");
  const [enroll, setEnroll] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [name, setName] = useState("");

  async function startTotp() {
    setError("");
    try {
      setEnroll(await post("/v1/auth/totp/enroll"));
    } catch (e) {
      setError(reauthHint(e));
    }
  }

  async function confirmTotp(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const r = await post<{ recovery_codes: string[]; csrf_token: string }>("/v1/auth/totp/confirm", { code: code.trim() });
      setRecovery(r.recovery_codes);
      setEnroll(null);
      setCode("");
      setCsrf(r.csrf_token);
      await onChange();
    } catch (err) {
      setError(reauthHint(err));
    }
  }

  async function disableTotp() {
    setError("");
    try {
      await post("/v1/auth/totp/disable");
      await onChange();
    } catch (e) {
      setError(reauthHint(e));
    }
  }

  async function regenerate() {
    setError("");
    try {
      setRecovery((await post<{ recovery_codes: string[] }>("/v1/auth/recovery-codes")).recovery_codes);
    } catch (e) {
      setError(reauthHint(e));
    }
  }

  async function addPasskey() {
    setError("");
    try {
      const begin = await post<{ ceremony_id: string; options: Parameters<typeof createPasskey>[0] }>("/v1/auth/passkey/register/begin");
      const cred = await createPasskey(begin.options);
      await post(`/v1/auth/passkey/register/finish?cid=${encodeURIComponent(begin.ceremony_id)}&name=${encodeURIComponent(name.trim() || "Passkey")}`, cred);
      setName("");
      passkeys.reload();
      await onChange();
    } catch (e) {
      if (!isCancelled(e)) setError(reauthHint(e));
    }
  }

  async function removePasskey(id: string) {
    setError("");
    try {
      await del(`/v1/auth/passkeys/${id}`);
      passkeys.reload();
      await onChange();
    } catch (e) {
      setError(reauthHint(e));
    }
  }

  return (
    <Card title="Sign-in security">
      {error && <ErrorBox message={error} />}
      {!fresh && <p className="mb-2 text-xs text-slate-500">Changing these settings may ask you to sign in again first.</p>}

      <h3 className="text-sm font-semibold">Authenticator app (TOTP)</h3>
      <p className="mb-2 text-sm">{totpEnabled ? <Badge tone="green">enabled</Badge> : <Badge>off</Badge>}</p>
      {!totpEnabled && !enroll && <Button variant="secondary" onClick={() => void startTotp()}>Set up authenticator</Button>}
      {enroll && (
        <form onSubmit={confirmTotp} className="space-y-2" aria-label="Confirm authenticator">
          <p className="text-sm">Add this key to your authenticator app, then enter the 6-digit code it shows.</p>
          <p className="break-all rounded bg-slate-100 p-2 font-mono text-xs dark:bg-slate-800">{enroll.secret}</p>
          <Field label="Code" value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" required />
          <Button type="submit">Confirm</Button>
        </form>
      )}
      {totpEnabled && (
        <div className="flex gap-2">
          <Button variant="secondary" onClick={() => void regenerate()}>New recovery codes</Button>
          <Button variant="danger" onClick={() => void disableTotp()}>Turn off</Button>
        </div>
      )}
      {recovery && (
        <div className="mt-3">
          <Notice tone="amber">
            <p className="font-medium">Recovery codes. Each works once. Store them somewhere safe; they will not be shown again.</p>
            <ul className="mt-2 grid grid-cols-2 gap-1 font-mono text-xs">
              {recovery.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <Button variant="secondary" className="mt-2" onClick={() => setRecovery(null)}>I have saved them</Button>
          </Notice>
        </div>
      )}

      <h3 className="mb-1 mt-5 text-sm font-semibold">Passkeys</h3>
      {passkeys.data && passkeys.data.passkeys.length === 0 && <p className="text-sm text-slate-500">No passkeys yet.</p>}
      <ul className="space-y-1 text-sm">
        {passkeys.data?.passkeys.map((p) => (
          <li key={p.id} className="flex items-center justify-between gap-2">
            <span>
              {p.name} <span className="text-xs text-slate-500">added {formatTime(p.created_at)}</span>
            </span>
            <Button variant="secondary" onClick={() => void removePasskey(p.id)}>Remove</Button>
          </li>
        ))}
      </ul>
      {passkeysSupported() ? (
        <div className="mt-2 flex items-end gap-2">
          <Field label="Passkey name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Laptop" maxLength={60} />
          <Button variant="secondary" onClick={() => void addPasskey()}>Add passkey</Button>
        </div>
      ) : (
        <p className="mt-2 text-xs text-slate-500">This browser does not support passkeys.</p>
      )}
    </Card>
  );
}

function Contacts() {
  const channels = useQuery<{ channels: Channel[] }>("/v1/alert-channels");
  const mine = useQuery<{ channel_ids: string[] }>("/v1/me/contacts");
  const [selected, setSelected] = useState<string[] | null>(null);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const ids = selected ?? mine.data?.channel_ids ?? [];
  const verified = (channels.data?.channels ?? []).filter((c) => c.verified);

  async function save() {
    setError("");
    setMsg("");
    try {
      await put("/v1/me/contacts", { channel_ids: ids });
      setMsg("Saved.");
      mine.reload();
      setSelected(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <Card title="How I get paged">
      <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">When an escalation policy reaches you through an on-call schedule, these verified channels are used (up to 5).</p>
      {error && <ErrorBox message={error} />}
      {verified.length === 0 ? (
        <Empty>Verify a channel on the Alerts page first.</Empty>
      ) : (
        <ul className="space-y-1">
          {verified.map((c) => (
            <li key={c.id}>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={ids.includes(c.id)} onChange={() => setSelected(ids.includes(c.id) ? ids.filter((x) => x !== c.id) : [...ids, c.id])} />
                {c.name} <span className="text-xs text-slate-500">({c.kind}: {c.summary})</span>
              </label>
            </li>
          ))}
        </ul>
      )}
      <div className="mt-3 flex items-center gap-3">
        <Button variant="secondary" onClick={() => void save()} disabled={verified.length === 0}>Save</Button>
        {msg && <span className="text-sm text-green-800 dark:text-green-300">{msg}</span>}
      </div>
    </Card>
  );
}

function ApiKeys() {
  const keys = useQuery<{ keys: ApiKey[] }>("/v1/api-keys");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [token, setToken] = useState("");
  const [error, setError] = useState("");

  async function create(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const r = await post<{ token: string }>("/v1/api-keys", { name: name.trim(), role, ttl_seconds: 90 * 24 * 3600 });
      setToken(r.token);
      setName("");
      keys.reload();
    } catch (err) {
      setError(reauthHint(err));
    }
  }

  async function revoke(id: string) {
    setError("");
    try {
      await del(`/v1/api-keys/${id}`);
      keys.reload();
    } catch (err) {
      setError(reauthHint(err));
    }
  }

  return (
    <Card title="API keys">
      {error && <ErrorBox message={error} />}
      {token && (
        <div className="mb-3">
          <Notice tone="green">
            <p className="font-medium">Copy this key now; it is shown only once.</p>
            <p className="mt-1 break-all font-mono text-xs">{token}</p>
            <Button variant="secondary" className="mt-2" onClick={() => setToken("")}>I have saved it</Button>
          </Notice>
        </div>
      )}
      {keys.data && keys.data.keys.length === 0 ? (
        <Empty>No API keys.</Empty>
      ) : (
        keys.data && (
          <Table headers={["Name", "Key", "Role", "Last used", "Expires", ""]}>
            {keys.data.keys.map((k) => (
              <tr key={k.id}>
                <td className={td}>{k.name}</td>
                <td className={`${td} font-mono text-xs`}>velk_{k.prefix}…</td>
                <td className={td}>{k.role}</td>
                <td className={td}>{formatTime(k.last_used_at)}</td>
                <td className={td}>{k.revoked_at ? <Badge tone="red">revoked</Badge> : formatTime(k.expires_at)}</td>
                <td className={td}>{!k.revoked_at && <Button variant="secondary" onClick={() => void revoke(k.id)}>Revoke</Button>}</td>
              </tr>
            ))}
          </Table>
        )
      )}
      <form onSubmit={create} className="mt-4 grid items-end gap-2 sm:grid-cols-3" aria-label="New API key">
        <Field label="Key name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
        <Select label="Role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          <option value="viewer">Viewer (read only)</option>
          <option value="member">Member</option>
          <option value="admin">Admin</option>
        </Select>
        <Button type="submit" variant="secondary">Create key (90 days)</Button>
      </form>
    </Card>
  );
}

function Members() {
  const members = useQuery<{ members: Member[] }>("/v1/members");
  return (
    <Card title="Team members">
      {members.error && <ErrorBox message={members.error} onRetry={members.reload} />}
      {members.data && (
        <ul className="divide-y divide-slate-100 text-sm dark:divide-slate-800">
          {members.data.members.map((m) => (
            <li key={m.user_id} className="flex justify-between py-1">
              <span>{m.email}</span>
              <Badge>{m.role}</Badge>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
