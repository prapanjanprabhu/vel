import Head from "next/head";
import Link from "next/link";
import { useRouter } from "next/router";
import { useState, type FormEvent } from "react";
import { AuthLayout } from "@/components/AuthLayout";
import { Button, ErrorBox, Field } from "@/components/ui";
import { errorMessage, post } from "@/lib/api";
import { useSession } from "@/lib/session";

export default function Register() {
  const { adopt } = useSession();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [team, setTeam] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const r = await post<{ csrf_token: string }>("/v1/auth/register", { email, password, team_name: team }, { quiet: true });
      await adopt(r.csrf_token);
      await router.replace("/monitors");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="Create your Vel account" subtitle="Free to start. You will be the owner of a new team.">
      <Head>
        <title>Create account · Vel</title>
      </Head>
      <form onSubmit={submit} className="space-y-4" aria-label="Create account">
        {error && <ErrorBox message={error} />}
        <Field label="Team name" value={team} onChange={(e) => setTeam(e.target.value)} required maxLength={80} />
        <Field label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required />
        <Field label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" hint="At least 12 characters. A passphrase works well." minLength={12} required />
        <Button type="submit" disabled={busy} className="w-full">
          Create account
        </Button>
      </form>
      <p className="mt-8 text-sm text-slate-600 dark:text-slate-400">
        Already have an account? <Link href="/login">Sign in</Link>
      </p>
    </AuthLayout>
  );
}
