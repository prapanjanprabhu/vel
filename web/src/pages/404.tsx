import Head from "next/head";
import Link from "next/link";

export default function NotFound() {
  return (
    <main className="mx-auto max-w-md px-4 py-24 text-center">
      <Head>
        <title>Not found · Vel</title>
      </Head>
      <h1 className="mb-2 text-2xl font-bold">Page not found</h1>
      <p className="mb-6 text-slate-600 dark:text-slate-400">That page does not exist.</p>
      <Link href="/monitors">Back to monitors</Link>
    </main>
  );
}
