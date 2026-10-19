import type { AppProps } from "next/app";
import { DialogProvider } from "@/components/dialogs";
import { ToastProvider } from "@/components/toast";
import { SessionProvider } from "@/lib/session";
import "@/styles/globals.css";

export default function App({ Component, pageProps }: AppProps) {
  return (
    <SessionProvider>
      <ToastProvider>
        <DialogProvider>
          <Component {...pageProps} />
        </DialogProvider>
      </ToastProvider>
    </SessionProvider>
  );
}
