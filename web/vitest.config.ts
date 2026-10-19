import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

export default defineConfig({
  esbuild: { jsx: "automatic" },
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  test: { environment: "jsdom", globals: true, testTimeout: 20000, setupFiles: ["./src/test-setup.ts"], include: ["src/**/*.test.{ts,tsx}", "scripts/**/*.test.mjs"] },
});
