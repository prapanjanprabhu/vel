import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

export default defineConfig([
  ...nextVitals,
  ...nextTs,
  globalIgnores(["out/**", ".next/**", "node_modules/**", "next-env.d.ts"]),
  {
    rules: {
      // The whole point of the strict CSP: no raw HTML injection, no eval, no javascript: URLs.
      "react/no-danger": "error",
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-script-url": "error",
      "@typescript-eslint/no-explicit-any": "error",
    },
  },
]);
