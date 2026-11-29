import { defineConfig, devices } from "@playwright/test";

/**
 * Browser smoke tests against a running stack (docker compose) through nginx.
 * Optional env: E2E_BASE_URL (default http://127.0.0.1:8080). Account variables are added
 * when the journey gains sign-in (M1).
 */
export default defineConfig({
  testDir: "./e2e",
  timeout: 180_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://127.0.0.1:8080",
    trace: "retain-on-failure",
    acceptDownloads: true,
    viewport: { width: 1360, height: 900 },
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1360, height: 900 } },
    },
  ],
});
