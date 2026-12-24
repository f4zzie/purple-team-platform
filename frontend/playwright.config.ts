import { defineConfig } from "@playwright/test";

const port = process.env.PTP_PORT ?? "8101";

export default defineConfig({
  testDir: "e2e",
  // The pictures of the documentation are made on request only: npm run screenshots
  testIgnore: process.env.PTP_SCREENSHOTS ? [] : ["screenshots.spec.ts"],
  // One server, one database, one browser: the tests run in order.
  workers: 1,
  fullyParallel: false,
  forbidOnly: true,
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  outputDir: process.env.PTP_E2E_OUTPUT ?? "test-results",
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    viewport: { width: 1440, height: 900 },
    trace: "retain-on-failure",
    // Set this to use a Chromium that is installed already instead of Playwright's own.
    launchOptions: { executablePath: process.env.PTP_CHROMIUM || undefined },
  },
  webServer: {
    command: "../scripts/e2e_server.sh",
    url: `http://127.0.0.1:${port}/api/v1/health`,
    reuseExistingServer: false,
    timeout: 120_000,
    gracefulShutdown: { signal: "SIGTERM", timeout: 5000 },
  },
});
