import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const api = process.env.CONFIGGUARD_URL ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // The sample policies and their reviewed reports live next to the engine.
  server: {
    fs: {
      allow: [".", "../fixtures"],
      deny: [
        ".env",
        ".env.*",
        "*.{crt,pem,key}",
        "**/.git/**",
        "**/deploy/secrets/**",
        "**/backups/**",
      ],
    },
    proxy: { "/api": api },
  },
  preview: { proxy: { "/api": api } },
  build: { target: "es2023", assetsInlineLimit: 0, license: { fileName: "licenses.txt" } },
  test: {
    projects: [
      {
        extends: true,
        test: {
          name: "unit",
          include: ["src/**/*.test.{ts,tsx}"],
          environment: "jsdom",
          setupFiles: ["src/test-setup.ts"],
        },
      },
      {
        test: { name: "api", include: ["api-tests/**/*.test.ts"], testTimeout: 40_000 },
      },
    ],
  },
});
