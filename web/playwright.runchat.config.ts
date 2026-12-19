import { defineConfig } from "@playwright/test";

// White-box run chat E2E: the API (throwaway SQLite DB, fake execution engine, fake
// chat model) and vite. Run: `npm run test:e2e:runchat`.
const API_PORT = Number(process.env.RC_API_PORT ?? 18680);
const UI_PORT = Number(process.env.RC_UI_PORT ?? 18690);
const chromium = process.env.E2E_CHROMIUM;

export default defineConfig({
  testDir: "./e2e/runchat",
  testMatch: /.*\.spec\.ts/,
  outputDir: "./test-results/runchat",
  timeout: 90_000,
  expect: { timeout: 15_000 },
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${UI_PORT}`,
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
    launchOptions: chromium ? { executablePath: chromium } : {},
  },
  metadata: { apiUrl: `http://127.0.0.1:${API_PORT}` },
  webServer: [
    {
      command: `bash e2e/runchat/serve.sh api ${API_PORT}`,
      url: `http://127.0.0.1:${API_PORT}/health`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
    {
      command: `npx vite --port ${UI_PORT} --host 127.0.0.1 --strictPort`,
      url: `http://127.0.0.1:${UI_PORT}/login`,
      env: { VIGILO_API_URL: `http://127.0.0.1:${API_PORT}` },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
