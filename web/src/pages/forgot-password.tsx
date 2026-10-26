import Head from "next/head";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { AuthLayout } from "@/components/AuthLayout";
import { Button, ErrorBox, Field, Notice } from "@/components/ui";
import { errorMessage, post } from "@/lib/api";

export default function ForgotPassword() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await post("/v1/auth/password-reset/start", { email: email.trim() }, { quiet: true });
      setSent(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="Reset your password" subtitle="We will e-mail you a link that works once, for 30 minutes.">
      <Head>
        <title>Reset password · Vel</title>
      </Head>
      {sent ? (
        <Notice tone="green">
          If an account exists for that address, a reset link is on its way. Check your inbox (and spam). The same message is shown for every address, so nobody can use this page to find out who has an account.
        </Notice>
      ) : (
        <form onSubmit={submit} className="space-y-4" aria-label="Request a password reset">
          {error && <ErrorBox message={error} />}
          <Field label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required autoFocus />
          <Button type="submit" disabled={busy} className="w-full">
            Send reset link
          </Button>
        </form>
      )}
      <p className="mt-8 text-sm text-slate-600 dark:text-slate-400">
        <Link href="/login">Back to sign in</Link>
      </p>
    </AuthLayout>
  );
}
