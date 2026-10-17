import { Head, Html, Main, NextScript } from "next/document";

// No inline scripts or styles anywhere: the production CSP is script-src 'self'; style-src 'self'.
export default function Document() {
  return (
    <Html lang="en">
      <Head>
        <meta name="referrer" content="no-referrer" />
        <meta name="robots" content="noindex" />
        <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
      </Head>
      <body>
        <Main />
        <NextScript />
      </body>
    </Html>
  );
}
