import Head from "next/head";
import Link from "next/link";
import { useRouter } from "next/router";
import { useEffect, useState, useSyncExternalStore, type FormEvent } from "react";
import { AuthLayout } from "@/components/AuthLayout";
import { Button, ErrorBox, Field } from "@/components/ui";
import { errorMessage, post } from "@/lib/api";
import { useSession } from "@/lib/session";
import { getPasskeyAssertion, isCancelled, passkeysSupported } from "@/lib/webauthn";

interface LoginResponse {
  status: "ok" | "mfa_required";
  csrf_token?: string;
  mfa_token?: string;
}

interface BeginResponse {
  ceremony_id: string;
  options: Parameters<typeof getPasskeyAssertion>[0];
}

const subscribeNever = () => () => {};

export default function Login() {
  const { status, adopt } = useSession();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // false while prerendering and during hydration, then the real capability: no hydration mismatch.
  const canPasskey = useSyncExternalStore(subscribeNever, passkeysSupported, () => false);

  useEffect(() => {
    if (status === "authenticated") void router.replace("/monitors");
  }, [status, router]);

  async function finish(csrf: string | undefined) {
    await adopt(csrf ?? "");
    await router.replace("/monitors");
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      if (mfaToken) {
        const r = await post<LoginResponse>("/v1/auth/login/mfa", { mfa_token: mfaToken, code: code.trim() }, { quiet: true });
        await finish(r.csrf_token);
      } else {
        const r = await post<LoginResponse>("/v1/auth/login", { email, password }, { quiet: true });
        if (r.status === "mfa_required" && r.mfa_token) {
          setMfaToken(r.mfa_token);
          setPassword("");
        } else {
          await finish(r.csrf_token);
        }
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function passkey() {
    setError("");
    setBusy(true);
    try {
      const begin = await post<BeginResponse>("/v1/auth/passkey/login/begin", {}, { quiet: true });
      const credential = await getPasskeyAssertion(begin.options);
      const r = await post<LoginResponse>(`/v1/auth/passkey/login/finish?cid=${encodeURIComponent(begin.ceremony_id)}`, credential, { quiet: true });
      await finish(r.csrf_token);
    } catch (err) {
      if (!isCancelled(err)) setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="Sign in to Vel" subtitle="Welcome back. Use your password and authenticator code, or a passkey.">
      <Head>
        <title>Sign in · Vel</title>
      </Head>
      <form onSubmit={submit} className="space-y-4" aria-label="Sign in">
        {error && <ErrorBox message={error} />}
        {mfaToken ? (
          <>
            <Field label="Authentication code" hint="From your authenticator app, or a recovery code." value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="text" required autoFocus />
            <Button type="submit" disabled={busy} className="w-full">
              Verify
            </Button>
          </>
        ) : (
          <>
            <Field label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username webauthn" required autoFocus />
            <Field label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
            <p className="-mt-2 text-right text-sm">
              <Link href="/forgot-password">Forgot your password?</Link>
            </p>
            <Button type="submit" disabled={busy} className="w-full">
              Sign in
            </Button>
            {canPasskey && (
              <Button variant="secondary" disabled={busy} onClick={() => void passkey()} className="w-full">
                Sign in with a passkey
              </Button>
            )}
          </>
        )}
      </form>
      <p className="mt-8 text-sm text-slate-600 dark:text-slate-400">
        New to Vel? <Link href="/register">Create an account</Link>
        <span aria-hidden="true"> · </span>
        <Link href="/verify">Verify an audit proof</Link>
      </p>
    </AuthLayout>
  );
}
