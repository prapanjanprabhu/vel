import Head from "next/head";
import Link from "next/link";
import { useEffect, useState, useSyncExternalStore, type FormEvent } from "react";
import { AuthLayout } from "@/components/AuthLayout";
import { Button, ErrorBox, Field, Notice } from "@/components/ui";
import { errorMessage, post } from "@/lib/api";

const subscribeNever = () => () => {};

// The one-time token is read from the URL fragment once and kept here; the effect below then removes it from the
// address bar and history entry. A snapshot function must be idempotent, which this is: it only fills the variable.
let captured = "";
function tokenSnapshot(): string {
  if (!captured) captured = new URLSearchParams(window.location.hash.replace(/^#/, "")).get("token") ?? "";
  return captured;
}

export default function ResetPassword() {
  // false while prerendering and hydrating, then true: no hydration mismatch and no flash of the error view.
  const ready = useSyncExternalStore(subscribeNever, () => true, () => false);
  const token = useSyncExternalStore(subscribeNever, tokenSnapshot, () => "");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (token && window.location.hash) window.history.replaceState(null, "", window.location.pathname);
  }, [token]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (password !== again) {
      setError("The two passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await post("/v1/auth/password-reset/finish", { token, password }, { quiet: true });
      captured = "";
      setDone(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="Choose a new password" subtitle="Use at least 12 characters. A long phrase is better than a clever one.">
      <Head>
        <title>New password · Vel</title>
      </Head>
      {done ? (
        <>
          <Notice tone="green">Your password was changed and you were signed out everywhere. If you use two-factor authentication, you will still be asked for your code.</Notice>
          <p className="mt-6">
            <Link href="/login">Sign in</Link>
          </p>
        </>
      ) : ready && !token ? (
        <>
          <ErrorBox message="This page needs the link from your e-mail. Open the link again, or request a new one." />
          <p className="mt-6 text-sm">
            <Link href="/forgot-password">Request a new link</Link>
          </p>
        </>
      ) : (
        <form onSubmit={submit} className="space-y-4" aria-label="Choose a new password">
          {error && <ErrorBox message={error} />}
          <Field label="New password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" minLength={12} required autoFocus />
          <Field label="Repeat the new password" type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" minLength={12} required />
          <Button type="submit" disabled={busy || !ready} className="w-full">
            Change password
          </Button>
        </form>
      )}
    </AuthLayout>
  );
}
